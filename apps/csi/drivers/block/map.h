#ifndef GAMJA_BLOCK_MAP_H
#define GAMJA_BLOCK_MAP_H

#ifdef __KERNEL__
#include <linux/types.h>
typedef u8 gm_u8;
typedef u16 gm_u16;
typedef u32 gm_u32;
typedef u64 gm_u64;
#else
#include <stddef.h>
#include <stdint.h>
typedef uint8_t gm_u8;
typedef uint16_t gm_u16;
typedef uint32_t gm_u32;
typedef uint64_t gm_u64;
#endif

#define GM_BLOCK_MAP_MAX_ROUTES 64
#define GM_BLOCK_MAP_IMAGE_MAX (88 + GM_BLOCK_MAP_MAX_ROUTES * 56)

struct gm_block_route {
	gm_u32 shard;
	gm_u16 port;
	gm_u8 family;
	gm_u8 address[16];
	gm_u8 pool[16];
	gm_u32 scope;
	gm_u32 flow;
	gm_u64 epoch;
};

struct gm_block_map {
	gm_u64 epoch;
	gm_u64 generation;
	gm_u64 bytes;
	gm_u64 stripe_bytes;
	gm_u32 max_io_bytes;
	gm_u16 nr_routes;
	gm_u8 stripe_shift;
	gm_u8 lane_shift;
	gm_u8 volume[16];
	gm_u8 writer[16];
	struct gm_block_route route[GM_BLOCK_MAP_MAX_ROUTES];
};

struct gm_block_span {
	const struct gm_block_route *route;
	gm_u64 owner_offset;
	gm_u32 len;
};

/* Decode into a private map. Discard it on error, publish it immutable on success. */
int gm_block_map_decode(const gm_u8 *data, size_t len, struct gm_block_map *map);

/* Validate a decoded successor for the same attached device before publishing it. */
int gm_block_map_successor(const struct gm_block_map *active,
			   const struct gm_block_map *candidate);
int gm_block_map_reattach(const struct gm_block_map *active,
			  const struct gm_block_map *candidate);
int gm_block_map_move_lane(const struct gm_block_map *active,
			   const struct gm_block_map *candidate, gm_u32 lane);
int gm_block_map_equal(const struct gm_block_map *active,
		       const struct gm_block_map *candidate);

/* Resolve the first span of an aligned, nonempty request from a pinned map. */
int gm_block_map_span(const struct gm_block_map *map, gm_u64 offset,
		      gm_u64 len, struct gm_block_span *span);

#endif
