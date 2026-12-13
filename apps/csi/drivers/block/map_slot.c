#include <linux/errno.h>
#include <linux/refcount.h>
#include <linux/slab.h>

#include "map_slot.h"

struct gm_owned_map {
	refcount_t refs;
	struct gm_block_map map;
};

void gm_map_slot_init(struct gm_map_slot *slot)
{
	mutex_init(&slot->update);
	RCU_INIT_POINTER(slot->active, NULL);
}

const struct gm_block_map *gm_map_slot_get(struct gm_map_slot *slot)
{
	struct gm_owned_map *owned;

	rcu_read_lock();
	owned = rcu_dereference(slot->active);
	if (owned)
		refcount_inc(&owned->refs);
	rcu_read_unlock();
	return owned ? &owned->map : NULL;
}

void gm_map_slot_put(const struct gm_block_map *map)
{
	struct gm_owned_map *owned;

	if (!map)
		return;
	owned = container_of(map, struct gm_owned_map, map);
	if (refcount_dec_and_test(&owned->refs))
		kfree(owned);
}

static void gm_retire_map(struct gm_owned_map *old)
{
	if (!old)
		return;
	/* Readers may still be acquiring an I/O pin on the prior publication. */
	synchronize_rcu();
	gm_map_slot_put(&old->map);
}

static int gm_map_slot_replace(struct gm_map_slot *slot, const gm_u8 *data, size_t len,
			       bool reattach)
{
	struct gm_owned_map *old, *new;
	int error;

	new = kzalloc(sizeof(*new), GFP_KERNEL);
	if (!new)
		return -ENOMEM;
	error = gm_block_map_decode(data, len, &new->map);
	if (error)
		goto free;
	refcount_set(&new->refs, 1);

	mutex_lock(&slot->update);
	old = rcu_dereference_protected(slot->active, lockdep_is_held(&slot->update));
	if (old)
		error = reattach ? gm_block_map_reattach(&old->map, &new->map) :
				  gm_block_map_successor(&old->map, &new->map);
	else if (reattach)
		error = -ENXIO;
	if (!error)
		rcu_assign_pointer(slot->active, new);
	mutex_unlock(&slot->update);
	if (error)
		goto free;

	gm_retire_map(old);
	return 0;
free:
	kfree(new);
	return error;
}

int gm_map_slot_publish(struct gm_map_slot *slot, const gm_u8 *data, size_t len)
{
	return gm_map_slot_replace(slot, data, len, false);
}

int gm_map_slot_reattach(struct gm_map_slot *slot, const gm_u8 *data, size_t len)
{
	return gm_map_slot_replace(slot, data, len, true);
}

void gm_map_slot_clear(struct gm_map_slot *slot)
{
	struct gm_owned_map *old;

	mutex_lock(&slot->update);
	old = rcu_dereference_protected(slot->active, lockdep_is_held(&slot->update));
	rcu_assign_pointer(slot->active, NULL);
	mutex_unlock(&slot->update);
	gm_retire_map(old);
}
