#ifndef GAMJA_BLOCK_MAP_SLOT_H
#define GAMJA_BLOCK_MAP_SLOT_H

#include <linux/mutex.h>
#include <linux/rcupdate.h>

#include "map.h"

struct gm_owned_map;

struct gm_map_slot {
	struct mutex update;
	struct gm_owned_map __rcu *active;
};

void gm_map_slot_init(struct gm_map_slot *slot);

/* The caller serializes this with device removal and drains I/O before publishing
 * a successor. The control plane must already have fenced the previous owner. */
int gm_map_slot_publish(struct gm_map_slot *slot, const gm_u8 *data, size_t len);
int gm_map_slot_reattach(struct gm_map_slot *slot, const gm_u8 *data, size_t len);

const struct gm_block_map *gm_map_slot_get(struct gm_map_slot *slot);
void gm_map_slot_put(const struct gm_block_map *map);
void gm_map_slot_clear(struct gm_map_slot *slot);

#endif
