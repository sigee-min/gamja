#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/blk-mq.h>
#include <linux/blkdev.h>
#include <linux/err.h>
#include <linux/highmem.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#include "device.h"
#include "map_slot.h"
#include "rpc.h"
#include "trace.h"

#define GM_IO_SLOTS 2
#define GM_BUFFER_HALF (GM_BLOCK_QUEUE_BYTES / 2)

struct gm_request {
	struct list_head pending;
	const struct gm_block_map *map;
	u64 lanes;
	u64 trace_cookie;
	u64 queued_at;
	u64 dispatched_at;
	bool drain;
};

struct gm_io {
	struct work_struct work;
	struct gm_device *device;
	struct gm_rpc rpc;
	struct gm_request *request;
	u64 lanes;
	u8 halves;
};

struct gm_device {
	struct gm_map_slot maps;
	struct gm_connection connection[GM_BLOCK_MAP_MAX_ROUTES];
	DECLARE_BITMAP(write_uncertain, GM_BLOCK_MAP_MAX_ROUTES);
	struct gm_io io[GM_IO_SLOTS];
	struct gendisk *disk;
	struct mutex lifetime;
	spinlock_t dispatch;
	struct list_head pending;
	struct delayed_work keepalive;
	wait_queue_head_t lane_wait;
	u64 active_lanes;
	u64 held_lane;
	u64 bytes;
	u32 drain_pending;
	u8 busy_halves;
	u8 stripe_shift;
	unsigned int openers;
	bool dying;
	bool paused;
	bool lane_flushed;
	bool lane_rebound;
	u32 nr_connections;
	u32 io_lanes;
	u8 *buffer;
	char token[GM_BLOCK_TOKEN_MAX + 1];
};

static struct blk_mq_tag_set gm_tags;
static struct workqueue_struct *gm_workers;
static atomic64_t gm_trace_sequence = ATOMIC64_INIT(0);

static u32 gm_active_lanes(const struct gm_block_map *map)
{
	return min_t(u64, map->nr_routes, ((map->bytes - 1) >> map->stripe_shift) + 1);
}

static struct gm_io *gm_free_io(struct gm_device *device)
{
	u32 index;

	for (index = 0; index < GM_IO_SLOTS; index++)
		if (!device->io[index].lanes)
			return &device->io[index];
	return NULL;
}

static void gm_release_io(struct gm_device *device, struct gm_io *io)
{
	device->active_lanes &= ~io->lanes;
	device->busy_halves &= ~io->halves;
	io->lanes = 0;
	io->halves = 0;
}

/* Preserve FIFO order within every lane. A waiting operation blocks only
 * later operations touching its lanes. A buffer shortage keeps the oldest
 * buffer claimant first so a large request cannot starve behind small ones. */
static void gm_dispatch(struct gm_device *device)
{
	struct gm_request *request, *next;
	u64 blocked = device->active_lanes;

	list_for_each_entry_safe(request, next, &device->pending, pending) {
		struct request *rq = blk_mq_rq_from_pdu(request);
		struct gm_io *io;
		u8 halves = 0;

		if (request->lanes & blocked ||
		    (request->lanes & device->held_lane && !request->drain)) {
			blocked |= request->lanes;
			continue;
		}
		io = gm_free_io(device);
		if (!io)
			break;
		if (blk_rq_bytes(rq) > GM_BUFFER_HALF) {
			if (device->busy_halves)
				break;
			halves = 3;
		} else if (blk_rq_bytes(rq)) {
			halves = (device->busy_halves & 1) ? 2 : 1;
			if (device->busy_halves & halves)
				break;
		}
		list_del_init(&request->pending);
		request->map = gm_map_slot_get(&device->maps);
		if (request->drain) {
			request->drain = false;
			device->drain_pending--;
		}
		io->request = request;
		io->lanes = request->lanes;
		io->halves = halves;
		blocked |= io->lanes;
		device->active_lanes |= io->lanes;
		device->busy_halves |= halves;
		if (request->trace_cookie)
			request->dispatched_at = ktime_get_ns();
		queue_work(gm_workers, &io->work);
	}
}

static void gm_keepalive(struct work_struct *work)
{
	struct gm_device *device = container_of(to_delayed_work(work), struct gm_device, keepalive);
	struct request *credit;
	unsigned long deadline = jiffies + HZ;
	unsigned long flags;
	u32 lane;

	/* Keepalive shares the worker's request budget and yields under load. */
	credit = blk_mq_alloc_request(device->disk->queue, REQ_OP_DRV_IN, BLK_MQ_REQ_NOWAIT);
	if (IS_ERR(credit))
		goto reschedule;
	for (lane = 0; lane < device->io_lanes && time_before(jiffies, deadline); lane++) {
		const struct gm_block_map *map;
		struct gm_connection *connection = &device->connection[lane];
		struct gm_io *io;

		spin_lock_irqsave(&device->dispatch, flags);
		if (READ_ONCE(device->paused) || READ_ONCE(device->dying)) {
			spin_unlock_irqrestore(&device->dispatch, flags);
			break;
		}
		io = gm_free_io(device);
		if (!io || (!device->held_lane && !list_empty(&device->pending))) {
			spin_unlock_irqrestore(&device->dispatch, flags);
			break;
		}
		if (((device->active_lanes | device->held_lane) & BIT_ULL(lane)) ||
		    !gm_connection_usable(connection) ||
		    time_before(jiffies, connection->activity + 5 * HZ)) {
			spin_unlock_irqrestore(&device->dispatch, flags);
			continue;
		}
		io->lanes = BIT_ULL(lane);
		device->active_lanes |= io->lanes;
		map = gm_map_slot_get(&device->maps);
		spin_unlock_irqrestore(&device->dispatch, flags);

		gm_rpc_call(&io->rpc, connection, map, &map->route[lane], device->token,
			    GM_BLOCK_LIMIT, 0, NULL, map->max_io_bytes, deadline, NULL);
		gm_map_slot_put(map);

		spin_lock_irqsave(&device->dispatch, flags);
		if (io->lanes & device->held_lane)
			wake_up(&device->lane_wait);
		gm_release_io(device, io);
		gm_dispatch(device);
		spin_unlock_irqrestore(&device->dispatch, flags);
	}
	blk_mq_free_request(credit);
reschedule:
	if (!READ_ONCE(device->paused) && !READ_ONCE(device->dying))
		schedule_delayed_work(&device->keepalive, 5 * HZ);
}

static int gm_import_lane(struct gm_device *device, struct gm_connection *connection,
			  const struct gm_block_map *map, u32 lane, int fd, const char *token)
{
	const struct gm_block_route *route = &map->route[lane];
	int error = gm_connection_import(connection, fd, route);

	if (error)
		return error;
	error = gm_rpc_call(&device->io[0].rpc, connection, map, route, token,
			    GM_BLOCK_LIMIT, 0, NULL, map->max_io_bytes, jiffies + 30 * HZ, NULL);
	if (error)
		gm_connection_release(connection);
	return error;
}

static int gm_buffer_copy(struct request *rq, u8 *buffer, bool into_buffer)
{
	struct req_iterator iter;
	struct bio_vec bvec;
	u32 remaining = blk_rq_bytes(rq);

	rq_for_each_segment(bvec, rq, iter) {
		void *mapped;

		if (bvec.bv_len > remaining)
			return -EIO;
		mapped = bvec_kmap_local(&bvec);
		if (into_buffer)
			memcpy(buffer, mapped, bvec.bv_len);
		else
			memcpy(mapped, buffer, bvec.bv_len);
		kunmap_local(mapped);
		buffer += bvec.bv_len;
		remaining -= bvec.bv_len;
	}
	return remaining ? -EIO : 0;
}

/* Dispatch/hold serializes each lane. Only a validated successor grant can
 * replace its write state, independently of transport availability. */
static int gm_lane_rpc(struct gm_rpc *rpc, struct gm_connection *connection,
		       unsigned long *write_uncertain,
		       const struct gm_block_map *map, u32 index, const char *token,
		       enum gm_block_op op, u64 offset, void *payload, u32 length,
		       unsigned long deadline)
{
	bool uncertain = false;
	int error;

	if (write_uncertain && test_bit(index, write_uncertain))
		return -EIO;
	error = gm_rpc_call(rpc, connection, map, &map->route[index], token,
			    op, offset, payload, length, deadline, write_uncertain ? &uncertain : NULL);
	if (uncertain)
		set_bit(index, write_uncertain);
	return error;
}

static int gm_flush(struct gm_rpc *rpc, const struct gm_block_map *map,
		    struct gm_connection *connections, unsigned long *write_uncertain,
		    const char *token,
		    unsigned long deadline)
{
	u32 count = gm_active_lanes(map);
	int failure = 0;
	u32 i;

	for (i = 0; i < count; i++) {
		int error = gm_lane_rpc(rpc, &connections[i], write_uncertain, map, i, token,
				       GM_BLOCK_FLUSH, 0, NULL, 0, deadline);
		if (!failure && error)
			failure = error;
	}
	return failure;
}

static int gm_data_io(struct gm_io *io, const struct gm_block_map *map,
		      struct request *rq, enum gm_block_op op, unsigned long deadline)
{
	struct gm_device *device = io->device;
	u64 position = (u64)blk_rq_pos(rq) << SECTOR_SHIFT;
	u32 remaining = blk_rq_bytes(rq);
	u8 *buffer = device->buffer + (io->halves == 2 ? GM_BUFFER_HALF : 0);
	u8 *payload = buffer;
	int error;

	if (!remaining || remaining > GM_BLOCK_QUEUE_BYTES)
		return -EINVAL;
	if (op != GM_BLOCK_READ) {
		error = gm_buffer_copy(rq, payload, true);
		if (error)
			return error;
	}
	while (remaining) {
		struct gm_block_span span;
		u32 index;

		error = gm_block_map_span(map, position, remaining, &span);
		if (error)
			return error;
		index = span.route - map->route;
		error = gm_lane_rpc(&io->rpc, &device->connection[index], device->write_uncertain,
				    map, index, device->token,
				    op, span.owner_offset, payload, span.len, deadline);
		if (error)
			return error;
		remaining -= span.len;
		position += span.len;
		payload += span.len;
	}
	if (op == GM_BLOCK_READ)
		return gm_buffer_copy(rq, buffer, false);
	return 0;
}

static void gm_execute(struct work_struct *work)
{
	struct gm_io *io = container_of(work, struct gm_io, work);
	struct gm_device *device = io->device;
	struct gm_request *request = io->request;
	struct request *rq = blk_mq_rq_from_pdu(request);
	const struct gm_block_map *map = request->map;
	unsigned long deadline = jiffies + 30 * HZ;
	u64 started = 0, executed = 0;
	unsigned long flags;
	int error;

	if (request->trace_cookie) {
		io->rpc.trace_cookie = request->trace_cookie;
		io->rpc.trace_span = 0;
		started = ktime_get_ns();
	}
	switch (req_op(rq)) {
	case REQ_OP_READ:
		error = gm_data_io(io, map, rq, GM_BLOCK_READ, deadline);
		break;
	case REQ_OP_WRITE:
		error = gm_data_io(io, map, rq,
				   rq->cmd_flags & REQ_FUA ? GM_BLOCK_WRITE_FUA : GM_BLOCK_WRITE,
				   deadline);
		break;
	case REQ_OP_FLUSH:
		error = gm_flush(&io->rpc, map, device->connection, device->write_uncertain,
				 device->token, deadline);
		break;
	default:
		error = -EOPNOTSUPP;
	}
	if (request->trace_cookie) {
		executed = ktime_get_ns();
		io->rpc.trace_cookie = 0;
	}
	gm_map_slot_put(map);
	spin_lock_irqsave(&device->dispatch, flags);
	if (io->lanes & device->held_lane)
		wake_up(&device->lane_wait);
	gm_release_io(device, io);
	gm_dispatch(device);
	spin_unlock_irqrestore(&device->dispatch, flags);
	if (request->trace_cookie)
		trace_gamja_block_request(request->trace_cookie, disk_devt(device->disk),
					  (u64)blk_rq_pos(rq) << SECTOR_SHIFT, blk_rq_bytes(rq),
					  req_op(rq), request->lanes,
					  request->dispatched_at - request->queued_at,
					  started - request->dispatched_at, executed - started,
					  ktime_get_ns() - executed, error);
	blk_mq_end_request(rq, errno_to_blk_status(error));
}

static blk_status_t gm_queue(struct blk_mq_hw_ctx *hctx, const struct blk_mq_queue_data *data)
{
	struct request *rq = data->rq;
	struct gm_device *device = hctx->queue->queuedata;
	struct gm_request *request = blk_mq_rq_to_pdu(rq);
	u64 position = (u64)blk_rq_pos(rq) << SECTOR_SHIFT;
	u32 bytes = blk_rq_bytes(rq);
	unsigned long flags;
	u64 first, last, stripe, lanes = 0;

	switch (req_op(rq)) {
	case REQ_OP_READ:
	case REQ_OP_WRITE:
		if (!bytes || bytes > GM_BLOCK_QUEUE_BYTES ||
		    position > device->bytes || bytes > device->bytes - position ||
		    ((position | bytes) & 4095)) {
			return BLK_STS_IOERR;
		}
		first = position >> device->stripe_shift;
		last = (position + bytes - 1) >> device->stripe_shift;
		for (stripe = first; stripe <= last; stripe++)
			lanes |= BIT_ULL(stripe & (device->nr_connections - 1));
		break;
	case REQ_OP_FLUSH:
		lanes = U64_MAX;
		break;
	default:
		return BLK_STS_NOTSUPP;
	}
	request->lanes = lanes;
	request->drain = false;
	request->trace_cookie = 0;
	if (trace_gamja_block_request_enabled() || trace_gamja_block_owner_rpc_enabled()) {
		request->trace_cookie = atomic64_inc_return(&gm_trace_sequence);
		request->queued_at = ktime_get_ns();
	}
	blk_mq_start_request(rq);
	spin_lock_irqsave(&device->dispatch, flags);
	list_add_tail(&request->pending, &device->pending);
	gm_dispatch(device);
	spin_unlock_irqrestore(&device->dispatch, flags);
	return BLK_STS_OK;
}

static enum blk_eh_timer_return gm_timeout(struct request *rq)
{
	/* Only the worker completes requests. Each owner call uses its deadline. */
	return BLK_EH_RESET_TIMER;
}

static const struct blk_mq_ops gm_mq_ops = {
	.queue_rq = gm_queue,
	.timeout = gm_timeout,
};

int gm_device_system_init(void)
{
	int error;

	gm_workers = alloc_workqueue("gamja-block", WQ_UNBOUND | WQ_MEM_RECLAIM, GM_BLOCK_DEVICES);
	if (!gm_workers)
		return -ENOMEM;
	gm_tags.ops = &gm_mq_ops;
	gm_tags.nr_hw_queues = 1;
	gm_tags.queue_depth = GM_BLOCK_DEVICES;
	gm_tags.cmd_size = sizeof(struct gm_request);
	gm_tags.numa_node = NUMA_NO_NODE;
	gm_tags.flags = BLK_MQ_F_NO_SCHED;
	gm_tags.timeout = 30 * HZ;
	error = blk_mq_alloc_tag_set(&gm_tags);
	if (error)
		destroy_workqueue(gm_workers);
	return error;
}

void gm_device_system_exit(void)
{
	destroy_workqueue(gm_workers);
	blk_mq_free_tag_set(&gm_tags);
}

static int gm_open(struct gendisk *disk, blk_mode_t mode)
{
	struct gm_device *device = disk->private_data;
	int error = 0;

	mutex_lock(&device->lifetime);
	if (device->dying)
		error = -ENXIO;
	else
		device->openers++;
	mutex_unlock(&device->lifetime);
	return error;
}

static void gm_release(struct gendisk *disk)
{
	struct gm_device *device = disk->private_data;

	mutex_lock(&device->lifetime);
	device->openers--;
	mutex_unlock(&device->lifetime);
}

static const struct block_device_operations gm_disk_ops = {
	.owner = THIS_MODULE,
	.open = gm_open,
	.release = gm_release,
};

static void gm_device_free(struct gm_device *device)
{
	u32 i;

	for (i = 0; i < device->nr_connections; i++)
		gm_connection_release(&device->connection[i]);
	gm_map_slot_clear(&device->maps);
	kvfree(device->buffer);
	kfree_sensitive(device);
}

/* An unrelated attachment is not a match. A conflicting grant for this writer
 * must not create a second local device or detach the currently mapped volume. */
int gm_device_match_grant(struct gm_device *device, const struct gm_block_map *grant)
{
	const struct gm_block_map *map = gm_map_slot_get(&device->maps);
	int result = 0;

	if (map && !memcmp(map->volume, grant->volume, sizeof(map->volume)) &&
	    !memcmp(map->writer, grant->writer, sizeof(map->writer)))
		result = gm_block_map_equal(map, grant) ? 1 : -ESTALE;
	gm_map_slot_put(map);
	return result;
}

struct gm_device *gm_device_add(int major, u32 minor, const gm_u8 *image, size_t image_len,
				const int *fds, u32 nr_fds, const char *token)
{
	struct gm_device *device;
	const struct gm_block_map *map = NULL;
	struct gendisk *disk;
	int error;
	u32 i;

	device = kzalloc(sizeof(*device), GFP_KERNEL);
	if (!device)
		return ERR_PTR(-ENOMEM);
	gm_map_slot_init(&device->maps);
	mutex_init(&device->lifetime);
	spin_lock_init(&device->dispatch);
	init_waitqueue_head(&device->lane_wait);
	INIT_LIST_HEAD(&device->pending);
	for (i = 0; i < GM_IO_SLOTS; i++) {
		device->io[i].device = device;
		INIT_WORK(&device->io[i].work, gm_execute);
	}
	INIT_DELAYED_WORK(&device->keepalive, gm_keepalive);
	error = gm_map_slot_publish(&device->maps, image, image_len);
	if (error)
		goto free;
	map = gm_map_slot_get(&device->maps);
	if (map->nr_routes != nr_fds) {
		error = -EINVAL;
		goto free;
	}
	device->bytes = map->bytes;
	device->stripe_shift = map->stripe_shift;
	device->io_lanes = gm_active_lanes(map);
	strscpy(device->token, token, sizeof(device->token));
	for (i = 0; i < nr_fds; i++) {
		error = gm_import_lane(device, &device->connection[i], map, i, fds[i], token);
		if (error)
			goto free;
		device->nr_connections++;
	}
	error = gm_flush(&device->io[0].rpc, map, device->connection, NULL, token, jiffies + 30 * HZ);
	if (error)
		goto free;
	device->buffer = kvmalloc(GM_BLOCK_QUEUE_BYTES, GFP_KERNEL);
	if (!device->buffer) {
		error = -ENOMEM;
		goto free;
	}
	disk = blk_mq_alloc_disk(&gm_tags, device);
	if (IS_ERR(disk)) {
		error = PTR_ERR(disk);
		goto free;
	}
	device->disk = disk;
	disk->major = major;
	disk->first_minor = minor;
	disk->minors = 1;
	disk->flags = GENHD_FL_NO_PART;
	disk->fops = &gm_disk_ops;
	disk->private_data = device;
	snprintf(disk->disk_name, DISK_NAME_LEN, "gamja%u", minor);
	blk_queue_logical_block_size(disk->queue, 4096);
	blk_queue_physical_block_size(disk->queue, 4096);
	blk_queue_max_hw_sectors(disk->queue, GM_BLOCK_QUEUE_BYTES >> SECTOR_SHIFT);
	/* BlockOwner WRITE acknowledges only after the sector and its references are durable. */
	blk_queue_write_cache(disk->queue, false, false);
	set_capacity(disk, map->bytes >> SECTOR_SHIFT);
	error = add_disk(disk);
	if (error)
		goto put_disk;
	schedule_delayed_work(&device->keepalive, 5 * HZ);
	gm_map_slot_put(map);
	return device;

put_disk:
	put_disk(disk);
free:
	gm_map_slot_put(map);
	gm_device_free(device);
	return ERR_PTR(error);
}

static void gm_unhold_lane(struct gm_device *device)
{
	struct gm_request *request;
	unsigned long flags;

	spin_lock_irqsave(&device->dispatch, flags);
	list_for_each_entry(request, &device->pending, pending)
		request->drain = false;
	device->held_lane = 0;
	device->drain_pending = 0;
	device->lane_flushed = false;
	device->lane_rebound = false;
	gm_dispatch(device);
	spin_unlock_irqrestore(&device->dispatch, flags);
}

int gm_device_remove(struct gm_device *device)
{
	u32 i;

	mutex_lock(&device->lifetime);
	if (device->openers) {
		mutex_unlock(&device->lifetime);
		return -EBUSY;
	}
	WRITE_ONCE(device->dying, true);
	mutex_unlock(&device->lifetime);
	cancel_delayed_work_sync(&device->keepalive);
	if (device->held_lane)
		gm_unhold_lane(device);
	if (device->paused)
		blk_mq_unfreeze_queue(device->disk->queue);
	del_gendisk(device->disk);
	put_disk(device->disk);
	for (i = 0; i < GM_IO_SLOTS; i++)
		cancel_work_sync(&device->io[i].work);
	gm_device_free(device);
	return 0;
}

/* Serialize management operations externally. Freeze drains admitted I/O
 * before management uses the connections or changes their map. */
int gm_device_pause(struct gm_device *device)
{
	if (device->paused || device->held_lane)
		return -EBUSY;
	WRITE_ONCE(device->paused, true);
	cancel_delayed_work_sync(&device->keepalive);
	blk_mq_freeze_queue(device->disk->queue);
	return 0;
}

int gm_device_hold(struct gm_device *device)
{
	const struct gm_block_map *map;
	int error;

	if (!device->paused) {
		error = gm_device_pause(device);
		if (error)
			return error;
	}
	map = gm_map_slot_get(&device->maps);
	if (!map)
		return -ENXIO;
	error = gm_flush(&device->io[0].rpc, map, device->connection, device->write_uncertain,
				 device->token, jiffies + 30 * HZ);
	gm_map_slot_put(map);
	return error;
}

int gm_device_resume(struct gm_device *device)
{
	if (device->held_lane)
		return -EBUSY;
	if (!device->paused)
		return 0;
	WRITE_ONCE(device->paused, false);
	blk_mq_unfreeze_queue(device->disk->queue);
	schedule_delayed_work(&device->keepalive, 5 * HZ);
	return 0;
}

static bool gm_lane_drained(struct gm_device *device)
{
	unsigned long flags;
	bool drained;

	spin_lock_irqsave(&device->dispatch, flags);
	drained = !device->drain_pending && !(device->active_lanes & device->held_lane);
	spin_unlock_irqrestore(&device->dispatch, flags);
	return drained;
}

int gm_device_hold_lane(struct gm_device *device, u32 lane)
{
	const struct gm_block_map *map;
	struct gm_request *request;
	struct gm_rpc *rpc;
	unsigned long flags;
	unsigned long deadline = jiffies + 30 * HZ;
	u64 lane_bit;
	int error;

	if (lane >= device->io_lanes)
		return -EINVAL;
	lane_bit = BIT_ULL(lane);
	if (device->paused || (device->held_lane && device->held_lane != lane_bit))
		return -EBUSY;
	if (device->lane_flushed)
		return 0;

	spin_lock_irqsave(&device->dispatch, flags);
	if (!device->held_lane) {
		device->held_lane = lane_bit;
		list_for_each_entry(request, &device->pending, pending) {
			if (request->lanes & lane_bit) {
				request->drain = true;
				device->drain_pending++;
			}
		}
		gm_dispatch(device);
	}
	spin_unlock_irqrestore(&device->dispatch, flags);

	if (!wait_event_timeout(device->lane_wait, gm_lane_drained(device), 30 * HZ))
		return -ETIMEDOUT;
	rpc = kzalloc(sizeof(*rpc), GFP_KERNEL);
	if (!rpc)
		return -ENOMEM;
	map = gm_map_slot_get(&device->maps);
	error = gm_lane_rpc(rpc, &device->connection[lane], device->write_uncertain,
			    map, lane, device->token,
			    GM_BLOCK_FLUSH, 0, NULL, 0, deadline);
	gm_map_slot_put(map);
	kfree_sensitive(rpc);
	if (!error)
		device->lane_flushed = true;
	return error;
}

int gm_device_resume_lane(struct gm_device *device, u32 lane)
{
	if (lane >= device->io_lanes)
		return -EINVAL;
	if (!device->held_lane)
		return 0;
	if (device->held_lane != BIT_ULL(lane))
		return -EINVAL;
	gm_unhold_lane(device);
	return 0;
}

int gm_device_rebind_lane(struct gm_device *device, u32 lane, const gm_u8 *image,
			  size_t image_len, int fd, const char *token)
{
	const struct gm_block_map *active;
	struct gm_block_map *candidate;
	struct gm_connection replacement = {};
	struct gm_rpc *rpc;
	unsigned long deadline = jiffies + 30 * HZ;
	int error;

	if (lane >= device->io_lanes || device->held_lane != BIT_ULL(lane) ||
	    !device->lane_flushed || device->lane_rebound || strcmp(device->token, token))
		return -EINVAL;
	candidate = kzalloc(sizeof(*candidate), GFP_KERNEL);
	if (!candidate)
		return -ENOMEM;
	error = gm_block_map_decode(image, image_len, candidate);
	if (error)
		goto free_map;
	active = gm_map_slot_get(&device->maps);
	error = gm_block_map_move_lane(active, candidate, lane);
	gm_map_slot_put(active);
	if (error)
		goto free_map;
	rpc = kzalloc(sizeof(*rpc), GFP_KERNEL);
	if (!rpc) {
		error = -ENOMEM;
		goto free_map;
	}
	error = gm_connection_import(&replacement, fd, &candidate->route[lane]);
	if (error)
		goto free_rpc;
	error = gm_rpc_call(rpc, &replacement, candidate, &candidate->route[lane], token,
			    GM_BLOCK_LIMIT, 0, NULL, candidate->max_io_bytes, deadline, NULL);
	if (!error)
		error = gm_lane_rpc(rpc, &replacement, NULL, candidate, lane, token,
				    GM_BLOCK_FLUSH, 0, NULL, 0, deadline);
	if (!error)
		error = gm_map_slot_publish(&device->maps, image, image_len);
	if (!error) {
		/* The held lane owns neither a worker nor a keepalive exchange. */
		gm_connection_release(&device->connection[lane]);
		device->connection[lane] = replacement;
		device->lane_rebound = true;
	} else {
		gm_connection_release(&replacement);
	}
free_rpc:
	kfree_sensitive(rpc);
free_map:
	kfree(candidate);
	return error;
}

int gm_device_rebind(struct gm_device *device, const gm_u8 *image, size_t image_len,
		     const int *fds, u32 nr_fds, const char *token)
{
	struct gm_block_map *candidate;
	struct gm_connection *replacement;
	const struct gm_block_map *active;
	int error;
	u32 imported = 0, i;

	if (!device->paused || nr_fds != device->nr_connections)
		return -EINVAL;
	replacement = kcalloc(nr_fds, sizeof(*replacement), GFP_KERNEL);
	if (!replacement)
		return -ENOMEM;
	candidate = kzalloc(sizeof(*candidate), GFP_KERNEL);
	if (!candidate) {
		error = -ENOMEM;
		goto free_connections;
	}
	error = gm_block_map_decode(image, image_len, candidate);
	if (error)
		goto free_map;
	active = gm_map_slot_get(&device->maps);
	error = gm_block_map_reattach(active, candidate);
	gm_map_slot_put(active);
	if (error)
		goto free_map;
	while (imported < nr_fds) {
		error = gm_import_lane(device, &replacement[imported], candidate, imported,
				       fds[imported], token);
		if (error)
			goto release;
		imported++;
	}
	error = gm_flush(&device->io[0].rpc, candidate, replacement, NULL, token, jiffies + 30 * HZ);
	if (error)
		goto release;
	error = gm_map_slot_reattach(&device->maps, image, image_len);
	if (error)
		goto release;
	for (i = 0; i < nr_fds; i++) {
		gm_connection_release(&device->connection[i]);
		device->connection[i] = replacement[i];
	}
	bitmap_zero(device->write_uncertain, GM_BLOCK_MAP_MAX_ROUTES);
	memzero_explicit(device->token, sizeof(device->token));
	strscpy(device->token, token, sizeof(device->token));
	goto free_map;
release:
	while (imported)
		gm_connection_release(&replacement[--imported]);
free_map:
	kfree(candidate);
free_connections:
	kfree(replacement);
	return error;
}
