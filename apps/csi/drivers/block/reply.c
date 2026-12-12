#include <linux/ctype.h>
#include <linux/errno.h>
#include <linux/jiffies.h>
#include <linux/string.h>
#include <asm/unaligned.h>
#include <net/sock.h>
#include <uapi/linux/tls.h>

#include "rpc.h"

#define GM_HTTP_HEADER_MAX 4096
#define GM_HTTP_LINE_MAX 512
#define GM_BODY_MAX (GM_BLOCK_QUEUE_BYTES + 4096)
#define GM_TLS_APPLICATION_DATA 23
#define GM_STREAM_FRAME_MAX (64 * 1024)
#define GM_RPC_ERROR_MAX (1 + 4 + 2048)

static int gm_receive(struct gm_reply *reply, void *output, size_t length)
{
	union {
		struct cmsghdr align;
		char bytes[CMSG_SPACE(sizeof(u8))];
	} control;
	struct msghdr msg = {
		.msg_control = control.bytes,
		.msg_controllen = sizeof(control.bytes),
	};
	struct kvec vec = { .iov_base = output, .iov_len = length };
	struct cmsghdr *cmsg;
	int received;

	if (time_after_eq(jiffies, reply->deadline))
		return -ETIMEDOUT;
	WRITE_ONCE(reply->socket->sk->sk_rcvtimeo,
		   max_t(long, 1, (long)(reply->deadline - jiffies)));
	received = kernel_recvmsg(reply->socket, &msg, &vec, 1, length, 0);
	if (received <= 0)
		return received ? received : -ECONNRESET;
	if (msg.msg_flags & MSG_CTRUNC)
		return -EPROTO;
	for_each_cmsghdr(cmsg, &msg) {
		if (cmsg->cmsg_level != SOL_TLS || cmsg->cmsg_type != TLS_GET_RECORD_TYPE ||
		    cmsg->cmsg_len != CMSG_LEN(sizeof(u8)) ||
		    *(u8 *)CMSG_DATA(cmsg) != GM_TLS_APPLICATION_DATA)
			return -EPROTO;
	}
	return received;
}

static int gm_raw_bytes(struct gm_reply *reply, void *output, size_t len)
{
	size_t copied;
	int received;

	while (len) {
		copied = min_t(size_t, len, reply->end - reply->start);
		if (copied) {
			memcpy(output, reply->buffer + reply->start, copied);
			reply->start += copied;
		} else {
			received = gm_receive(reply, output, len);
			if (received < 0)
				return received;
			copied = received;
		}
		output = (u8 *)output + copied;
		len -= copied;
	}
	return 0;
}

static int gm_line(struct gm_reply *reply, char *line, size_t capacity)
{
	size_t length = 0;
	int received;
	u8 byte;

	while (length + 1 < capacity) {
		if (reply->start == reply->end) {
			received = gm_receive(reply, reply->buffer, sizeof(reply->buffer));
			if (received < 0)
				return received;
			reply->start = 0;
			reply->end = received;
		}
		byte = reply->buffer[reply->start++];
		if (byte == '\n') {
			if (!length || line[length - 1] != '\r')
				return -EPROTO;
			line[--length] = '\0';
			return length;
		}
		if (!byte || (byte < ' ' && byte != '\r' && byte != '\t') ||
		    (length && line[length - 1] == '\r'))
			return -EPROTO;
		line[length++] = byte;
	}
	return -EPROTO;
}

static int gm_headers(struct gm_reply *reply, int *status)
{
	char line[GM_HTTP_LINE_MAX], *value;
	bool has_length = false, seen_owner_request = false;
	size_t total = 0;
	int length;

	length = gm_line(reply, line, sizeof(line));
	if (length < 0)
		return length;
	if (length < 12 || memcmp(line, "HTTP/1.1 ", 9) ||
	    !isdigit(line[9]) || !isdigit(line[10]) || !isdigit(line[11]) ||
	    (length > 12 && line[12] != ' '))
		return -EPROTO;
	*status = 100 * (line[9] - '0') + 10 * (line[10] - '0') + line[11] - '0';
	while (total < GM_HTTP_HEADER_MAX) {
		length = gm_line(reply, line, sizeof(line));
		if (length < 0)
			return length;
		if (!length)
			return has_length != reply->chunked ? 0 : -EPROTO;
		total += length + 2;
		value = strchr(line, ':');
		if (!value)
			return -EPROTO;
		*value++ = '\0';
		value = strim(value);
		if (!strcasecmp(line, "content-length")) {
			if (has_length || kstrtou32(value, 10, &reply->pending) ||
			    reply->pending > GM_BODY_MAX)
				return -EPROTO;
			has_length = true;
		} else if (!strcasecmp(line, "transfer-encoding")) {
			if (reply->chunked || strcasecmp(value, "chunked"))
				return -EPROTO;
			reply->chunked = true;
		} else if (reply->trace_owner && !strcasecmp(line, "x-gamja-io-trace")) {
			/* Optional diagnostics must never change the RPC result. */
			if (seen_owner_request || !*value ||
			    value[strspn(value, "0123456789")] ||
			    kstrtou64(value, 10, &reply->owner_request))
				reply->owner_request = 0;
			seen_owner_request = true;
		}
	}
	return -EPROTO;
}

static int gm_next_chunk(struct gm_reply *reply)
{
	char line[16];
	int length = gm_line(reply, line, sizeof(line));

	if (length < 0)
		return length;
	if (!length || kstrtou32(line, 16, &reply->pending) || reply->pending > GM_BODY_MAX)
		return -EPROTO;
	if (reply->pending)
		return 0;
	length = gm_line(reply, line, sizeof(line));
	if (length)
		return length < 0 ? length : -EPROTO;
	reply->final = true;
	return 0;
}

static int gm_body_bytes(struct gm_reply *reply, void *output, size_t len)
{
	u8 suffix[2];
	size_t copied;
	int error;

	while (len) {
		if (!reply->pending && reply->chunked && !reply->final) {
			error = gm_next_chunk(reply);
			if (error)
				return error;
		}
		copied = min_t(size_t, len, reply->pending);
		if (!copied)
			return -EPROTO;
		error = gm_raw_bytes(reply, output, copied);
		if (error)
			return error;
		len -= copied;
		output = (u8 *)output + copied;
		reply->pending -= copied;
		if (!reply->pending && reply->chunked) {
			error = gm_raw_bytes(reply, suffix, sizeof(suffix));
			if (error || memcmp(suffix, "\r\n", sizeof(suffix)))
				return error ? error : -EPROTO;
		}
	}
	return 0;
}

static int gm_body_end(struct gm_reply *reply)
{
	int error;

	if (reply->pending)
		return -EPROTO;
	if (reply->chunked && !reply->final) {
		error = gm_next_chunk(reply);
		if (error)
			return error;
		if (!reply->final)
			return -EPROTO;
	}
	return reply->start == reply->end ? 0 : -EPROTO;
}

static int gm_error_payload(struct gm_reply *reply, u32 length)
{
	u8 detail[32], header[5];
	int error;

	if (length < sizeof(header) || length > GM_RPC_ERROR_MAX)
		return -EPROTO;
	error = gm_body_bytes(reply, header, sizeof(header));
	if (error)
		return error;
	length -= sizeof(header);
	if (!header[0] || header[0] > 9 || get_unaligned_le32(header + 1) != length)
		return -EPROTO;
	while (length) {
		u32 chunk = min_t(u32, sizeof(detail), length);

		error = gm_body_bytes(reply, detail, chunk);
		if (error)
			return error;
		length -= chunk;
	}
	error = gm_body_end(reply);
	if (error)
		return error;
	reply->error_tag = header[0];
	return header[0] == 9 ? -EACCES : -EREMOTEIO;
}

static int gm_read_stream(struct gm_reply *reply, u8 *payload, u32 length)
{
	u8 prefix[10], frame[5];
	u32 bytes;
	int error = gm_body_bytes(reply, prefix, sizeof(prefix));

	if (error || memcmp(prefix, "GAMJAB01\1\0", sizeof(prefix)))
		return error ? error : -EPROTO;
	for (;;) {
		error = gm_body_bytes(reply, frame, sizeof(frame));
		if (error)
			return error;
		bytes = (u32)frame[1] | (u32)frame[2] << 8 |
			(u32)frame[3] << 16 | (u32)frame[4] << 24;
		if (!frame[0] && !bytes && !length)
			return gm_body_end(reply);
		if (frame[0] == 2)
			return gm_error_payload(reply, bytes);
		if (frame[0] != 1 || !bytes || bytes > length || bytes > GM_STREAM_FRAME_MAX)
			return -EPROTO;
		error = gm_body_bytes(reply, payload, bytes);
		if (error)
			return error;
		payload += bytes;
		length -= bytes;
	}
}

int gm_reply_receive(struct gm_reply *reply, enum gm_block_op op, void *payload, u32 length)
{
	u8 prefix[11];
	int status, error;

	reply->error_tag = 0;
	error = gm_headers(reply, &status);
	if (error)
		return error;
	if (status == 200 && op == GM_BLOCK_READ)
		return gm_read_stream(reply, payload, length);
	if (reply->chunked || reply->pending < sizeof(prefix) ||
	    reply->pending > sizeof(prefix) + GM_RPC_ERROR_MAX)
		return -EPROTO;
	error = gm_body_bytes(reply, prefix, sizeof(prefix));
	if (error || memcmp(prefix, "GAMJAS01\1\0", 10))
		return error ? error : -EPROTO;
	if (status == 200) {
		if (prefix[10])
			return -EPROTO;
		if (op == GM_BLOCK_LIMIT) {
			u8 limit[4];

			error = gm_body_bytes(reply, limit, sizeof(limit));
			if (error)
				return error;
			if (get_unaligned_le32(limit) < length)
				return -EMSGSIZE;
		}
		return gm_body_end(reply);
	}
	if (prefix[10] != 1)
		return -EPROTO;
	return gm_error_payload(reply, reply->pending);
}
