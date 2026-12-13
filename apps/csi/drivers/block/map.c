#include "map.h"

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/string.h>
#else
#include <errno.h>
#include <string.h>
#endif

#define GM_HEADER_BYTES 88
#define GM_ROUTE_BYTES 56
#define GM_SECTOR_BYTES 4096
#define GM_MAX_IO_BYTES (1024 * 1024)

static gm_u16 gm_le16(const gm_u8 *bytes)
{
	return (gm_u16)bytes[0] | (gm_u16)bytes[1] << 8;
}

static gm_u32 gm_le32(const gm_u8 *bytes)
{
	return (gm_u32)gm_le16(bytes) | (gm_u32)gm_le16(bytes + 2) << 16;
}

static gm_u64 gm_le64(const gm_u8 *bytes)
{
	return (gm_u64)gm_le32(bytes) | (gm_u64)gm_le32(bytes + 4) << 32;
}

static int gm_nonzero(const gm_u8 *bytes, size_t len)
{
	gm_u8 any = 0;

	while (len--)
		any |= *bytes++;
	return any != 0;
}

static int gm_power_of_two(gm_u64 number)
{
	return number && !(number & (number - 1));
}

static gm_u8 gm_shift(gm_u64 number)
{
	gm_u8 shift = 0;

	while ((number >>= 1))
		shift++;
	return shift;
}

static int gm_decode_route(const gm_u8 *bytes, struct gm_block_route *route)
{
	route->shard = gm_le32(bytes);
	route->port = gm_le16(bytes + 4);
	route->family = bytes[6];
	route->epoch = gm_le64(bytes + 8);
	memcpy(route->address, bytes + 16, sizeof(route->address));
	memcpy(route->pool, bytes + 32, sizeof(route->pool));
	route->scope = gm_le32(bytes + 48);
	route->flow = gm_le32(bytes + 52);
	if (route->shard >= 65536 || !route->port || !route->epoch || bytes[7] ||
	    !gm_nonzero(route->pool, sizeof(route->pool)))
		return -EINVAL;

	switch (route->family) {
	case 4:
		if (!gm_nonzero(route->address, 4) ||
		    gm_nonzero(route->address + 4, 12) || route->scope || route->flow ||
		    (route->address[0] & 0xf0) == 0xe0)
			return -EINVAL;
		return 0;
	case 6:
		if (!gm_nonzero(route->address, 16) || route->address[0] == 0xff)
			return -EINVAL;
		return 0;
	default:
		return -EINVAL;
	}
}

int gm_block_map_decode(const gm_u8 *data, size_t len, struct gm_block_map *map)
{
	gm_u64 epoch = 0;
	gm_u16 count, lane, earlier;

	if (len < GM_HEADER_BYTES || memcmp(data, "GJBLKMAP", 8) ||
	    gm_le16(data + 8) != 1 || gm_le16(data + 10) ||
	    gm_le16(data + 14) || gm_le32(data + 84))
		return -EINVAL;
	count = gm_le16(data + 12);
	if (count < 2 || count > GM_BLOCK_MAP_MAX_ROUTES ||
	    !gm_power_of_two(count) || len != GM_HEADER_BYTES + GM_ROUTE_BYTES * (size_t)count)
		return -EINVAL;

	map->epoch = gm_le64(data + 16);
	map->generation = gm_le64(data + 24);
	map->bytes = gm_le64(data + 32);
	map->stripe_bytes = gm_le64(data + 40);
	memcpy(map->volume, data + 48, sizeof(map->volume));
	memcpy(map->writer, data + 64, sizeof(map->writer));
	map->max_io_bytes = gm_le32(data + 80);
	if (!map->generation || !gm_nonzero(map->volume, sizeof(map->volume)) ||
	    !gm_nonzero(map->writer, sizeof(map->writer)) || !map->max_io_bytes ||
	    map->max_io_bytes > GM_MAX_IO_BYTES || map->stripe_bytes < GM_SECTOR_BYTES ||
	    !gm_power_of_two(map->stripe_bytes) ||
	    ((map->max_io_bytes | map->bytes) & (GM_SECTOR_BYTES - 1)))
		return -EINVAL;
	map->stripe_shift = gm_shift(map->stripe_bytes);
	if ((map->bytes >> map->stripe_shift) < 2)
		return -EINVAL;
	map->lane_shift = gm_shift(count);

	for (lane = 0; lane < count; lane++) {
		struct gm_block_route *route = &map->route[lane];

		if (gm_decode_route(data + GM_HEADER_BYTES + GM_ROUTE_BYTES * lane, route))
			return -EINVAL;
		for (earlier = 0; earlier < lane; earlier++) {
			if (map->route[earlier].shard == route->shard)
				return -EINVAL;
		}
		if (route->epoch > ~(gm_u64)0 - epoch)
			return -EINVAL;
		epoch += route->epoch;
	}
	if (map->epoch != epoch)
		return -EINVAL;
	map->nr_routes = count;
	return 0;
}

static int gm_block_map_check_transition(const struct gm_block_map *active,
					 const struct gm_block_map *candidate)
{
	gm_u16 lane;

	if (candidate->bytes != active->bytes || candidate->stripe_bytes != active->stripe_bytes ||
	    candidate->nr_routes != active->nr_routes || candidate->max_io_bytes != active->max_io_bytes ||
	    memcmp(candidate->volume, active->volume, sizeof(active->volume)) ||
	    memcmp(candidate->writer, active->writer, sizeof(active->writer)))
		return -EINVAL;
	if (candidate->epoch < active->epoch)
		return -ESTALE;
	for (lane = 0; lane < active->nr_routes; lane++) {
		const struct gm_block_route *old = &active->route[lane];
		const struct gm_block_route *new = &candidate->route[lane];

		if (old->shard != new->shard)
			return -EINVAL;
		if (old->epoch > new->epoch)
			return -ESTALE;
		if (old->epoch == new->epoch &&
		    (old->port != new->port || old->family != new->family ||
		     old->scope != new->scope || old->flow != new->flow ||
		     memcmp(old->address, new->address, sizeof(old->address)) ||
		     memcmp(old->pool, new->pool, sizeof(old->pool))))
			return -ESTALE;
	}
	return 0;
}

int gm_block_map_successor(const struct gm_block_map *active,
			   const struct gm_block_map *candidate)
{
	if (candidate->generation != active->generation)
		return -EINVAL;
	if (candidate->epoch <= active->epoch)
		return -ESTALE;
	return gm_block_map_check_transition(active, candidate);
}

int gm_block_map_reattach(const struct gm_block_map *active,
			  const struct gm_block_map *candidate)
{
	if (candidate->generation <= active->generation)
		return -ESTALE;
	return gm_block_map_check_transition(active, candidate);
}

int gm_block_map_move_lane(const struct gm_block_map *active,
			   const struct gm_block_map *candidate, gm_u32 lane)
{
	const struct gm_block_route *old, *next;
	gm_u16 i;
	int error = gm_block_map_successor(active, candidate);

	if (error)
		return error;
	if (lane >= active->nr_routes)
		return -EINVAL;
	old = &active->route[lane];
	next = &candidate->route[lane];
	if (next->epoch - old->epoch != 1 || !memcmp(old->pool, next->pool, sizeof(old->pool)))
		return -EINVAL;
	for (i = 0; i < active->nr_routes; i++)
		if (i != lane && active->route[i].epoch != candidate->route[i].epoch)
			return -EINVAL;
	return 0;
}

int gm_block_map_equal(const struct gm_block_map *active,
		       const struct gm_block_map *candidate)
{
	return active->epoch == candidate->epoch &&
	       active->generation == candidate->generation &&
	       !gm_block_map_check_transition(active, candidate);
}

int gm_block_map_span(const struct gm_block_map *map, gm_u64 offset,
		      gm_u64 len, struct gm_block_span *span)
{
	gm_u64 stripe, within, stripe_left;

	if (!len || offset > map->bytes || len > map->bytes - offset ||
	    ((offset | len) & (GM_SECTOR_BYTES - 1)))
		return -EINVAL;
	stripe = offset >> map->stripe_shift;
	within = offset & (map->stripe_bytes - 1);
	stripe_left = map->stripe_bytes - within;
	if (len > stripe_left)
		len = stripe_left;
	if (len > map->max_io_bytes)
		len = map->max_io_bytes;
	span->route = &map->route[stripe & (map->nr_routes - 1)];
	span->owner_offset = ((stripe >> map->lane_shift) << map->stripe_shift) | within;
	span->len = len;
	return 0;
}
