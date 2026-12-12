#include "map.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

static int read_map(const char *path, struct gm_block_map *map)
{
	gm_u8 image[4096];
	size_t bytes;
	FILE *input = fopen(path, "rb");
	if (!input)
		return 1;
	bytes = fread(image, 1, sizeof(image), input);
	fclose(input);
	return gm_block_map_decode(image, bytes, map) ? 2 : 0;
}

int main(int argc, char **argv)
{
	struct gm_block_map map;
	int result, i;

	if (argc != 2 && argc != 3)
		return 1;
	result = read_map(argv[1], &map);
	if (result)
		return result;
	if (argc == 3) {
		struct gm_block_map candidate;
		result = read_map(argv[2], &candidate);
		if (result)
			return result;
		return gm_block_map_successor(&map, &candidate) ? 4 : 0;
	}
	printf("%" PRIu64 " %" PRIu64 " %u\n", map.epoch, map.generation, map.nr_routes);
	for (i = 0; i < map.nr_routes; i++) {
		const struct gm_block_route *route = &map.route[i];

		printf("%u %" PRIu64 " %u %u %u %u", route->shard, route->epoch,
		       route->port, route->family, route->scope, route->flow);
		for (int octet = 0; octet < 16; octet++)
			printf(" %u", route->address[octet]);
		putchar('\n');
	}
	gm_u64 offset, length;
	while (scanf("%" SCNu64 " %" SCNu64, &offset, &length) == 2) {
		struct gm_block_span span;

		if (gm_block_map_span(&map, offset, length, &span)) {
			puts("invalid");
			continue;
		}
		while (length) {
			if (gm_block_map_span(&map, offset, length, &span))
				return 3;
			printf("%u %" PRIu64 " %u\n", span.route->shard, span.owner_offset, span.len);
			offset += span.len;
			length -= span.len;
		}
	}
	return 0;
}
