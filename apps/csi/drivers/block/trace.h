#undef TRACE_SYSTEM
#define TRACE_SYSTEM gamja_block

#if !defined(GAMJA_BLOCK_TRACE_H) || defined(TRACE_HEADER_MULTI_READ)
#define GAMJA_BLOCK_TRACE_H

#include <linux/types.h>
#include <linux/kdev_t.h>
#include <linux/tracepoint.h>

#include "rpc.h"

TRACE_EVENT(gamja_block_request,
	TP_PROTO(u64 cookie, dev_t dev, u64 offset, u32 length, unsigned int op,
		 u64 lanes, u64 queue_ns, u64 schedule_ns, u64 execute_ns, u64 completion_ns, int error),

	TP_ARGS(cookie, dev, offset, length, op, lanes, queue_ns, schedule_ns,
		execute_ns, completion_ns, error),

	TP_STRUCT__entry(
		__field(u64, cookie)
		__field(dev_t, dev)
		__field(u64, offset)
		__field(u32, length)
		__field(unsigned int, op)
		__field(u64, lanes)
		__field(u64, queue_ns)
		__field(u64, schedule_ns)
		__field(u64, execute_ns)
		__field(u64, completion_ns)
		__field(u64, elapsed_ns)
		__field(int, error)
	),

	TP_fast_assign(
		__entry->cookie = cookie;
		__entry->dev = dev;
		__entry->offset = offset;
		__entry->length = length;
		__entry->op = op;
		__entry->lanes = lanes;
		__entry->queue_ns = queue_ns;
		__entry->schedule_ns = schedule_ns;
		__entry->execute_ns = execute_ns;
		__entry->completion_ns = completion_ns;
		__entry->elapsed_ns = queue_ns + schedule_ns + execute_ns + completion_ns;
		__entry->error = error;
	),

	TP_printk("cookie=%llu dev=%u:%u offset=%llu bytes=%u op=%u lanes=%llx queue_ns=%llu schedule_ns=%llu execute_ns=%llu completion_ns=%llu elapsed_ns=%llu error=%d",
		  __entry->cookie, MAJOR(__entry->dev), MINOR(__entry->dev),
		  __entry->offset, __entry->length, __entry->op, __entry->lanes,
		  __entry->queue_ns, __entry->schedule_ns, __entry->execute_ns,
		  __entry->completion_ns, __entry->elapsed_ns, __entry->error)
);

TRACE_EVENT(gamja_block_owner_rpc,
	TP_PROTO(u64 cookie, u32 span, const struct gm_block_route *route,
		 enum gm_block_op op, u64 offset, u32 length, u64 owner_request,
		 u64 started_ns, u64 elapsed_ns, int error),

	TP_ARGS(cookie, span, route, op, offset, length, owner_request, started_ns, elapsed_ns, error),

	TP_STRUCT__entry(
		__field(u64, cookie)
		__field(u32, span)
		__array(u8, pool, 16)
		__field(u32, shard)
		__field(u64, epoch)
		__field(unsigned int, op)
		__field(u64, offset)
		__field(u32, length)
		__field(u64, owner_request)
		__field(u64, started_ns)
		__field(u64, elapsed_ns)
		__field(int, error)
	),

	TP_fast_assign(
		__entry->cookie = cookie;
		__entry->span = span;
		memcpy(__entry->pool, route->pool, sizeof(__entry->pool));
		__entry->shard = route->shard;
		__entry->epoch = route->epoch;
		__entry->op = op;
		__entry->offset = offset;
		__entry->length = length;
		__entry->owner_request = owner_request;
		__entry->started_ns = started_ns;
		__entry->elapsed_ns = elapsed_ns;
		__entry->error = error;
	),

	TP_printk("cookie=%llu span=%u pool=%16phN shard=%u epoch=%llu op=%u offset=%llu bytes=%u owner_request=%llu started_ns=%llu elapsed_ns=%llu error=%d",
		  __entry->cookie, __entry->span, __entry->pool, __entry->shard,
		  __entry->epoch, __entry->op, __entry->offset, __entry->length,
		  __entry->owner_request, __entry->started_ns,
		  __entry->elapsed_ns, __entry->error)
);

#endif

#undef TRACE_INCLUDE_PATH
#define TRACE_INCLUDE_PATH .
#undef TRACE_INCLUDE_FILE
#define TRACE_INCLUDE_FILE trace
#include <trace/define_trace.h>
