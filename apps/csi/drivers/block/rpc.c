#include <asm/unaligned.h>
#include <linux/errno.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/string.h>
#include <linux/xarray.h>
#include <net/tcp.h>
#include <net/tls.h>

#include "rpc.h"
#include "trace.h"

#define GM_ACCESS_BYTES 63
#define GM_RANGE_BYTES 75

static DEFINE_XARRAY(gm_imported_sockets);

static bool gm_peer_matches(struct socket *socket, const struct gm_block_route *route)
{
	struct sockaddr_storage peer = {};

	if (kernel_getpeername(socket, (struct sockaddr *)&peer) < 0)
		return false;
	if (route->family == 4 && peer.ss_family == AF_INET) {
		const struct sockaddr_in *addr = (const struct sockaddr_in *)&peer;

		return addr->sin_port == htons(route->port) &&
		       !memcmp(&addr->sin_addr, route->address, 4);
	}
	if (route->family == 6 && peer.ss_family == AF_INET6) {
		const struct sockaddr_in6 *addr = (const struct sockaddr_in6 *)&peer;

		return addr->sin6_port == htons(route->port) &&
		       addr->sin6_scope_id == route->scope &&
		       !memcmp(&addr->sin6_addr, route->address, 16);
	}
	return false;
}

int gm_connection_import(struct gm_connection *connection, int fd,
			 const struct gm_block_route *route)
{
	struct tls_context *tls;
	const struct tcp_ulp_ops *ulp;
	struct socket *socket;
	struct sock *sk;
	int error;

	socket = sockfd_lookup(fd, &error);
	if (!socket)
		return error;
	sk = socket->sk;
	if (!sk || socket->type != SOCK_STREAM || sk->sk_protocol != IPPROTO_TCP ||
	    (sk->sk_family != AF_INET && sk->sk_family != AF_INET6) ||
	    socket->state != SS_CONNECTED || !gm_peer_matches(socket, route)) {
		error = -EINVAL;
		goto fail;
	}
	/* The privileged setup caller authenticates the peer and transfers exclusive
	 * use of the socket. Check that both directions use the TLS record layer. */
	lock_sock(sk);
	ulp = inet_csk(sk)->icsk_ulp_ops;
	tls = ulp && !strcmp(ulp->name, "tls") ? tls_get_ctx(sk) : NULL;
	if (!tls || tls->prot_info.version != TLS_1_2_VERSION ||
	    (tls->tx_conf != TLS_SW && tls->tx_conf != TLS_HW) ||
	    (tls->rx_conf != TLS_SW && tls->rx_conf != TLS_HW)) {
		release_sock(sk);
		error = -EPROTONOSUPPORT;
		goto fail;
	}
	release_sock(sk);
	error = xa_insert(&gm_imported_sockets, (unsigned long)sk, xa_mk_value(1), GFP_KERNEL);
	if (error)
		goto fail;
	connection->unusable = false;
	connection->socket = socket;
	return 0;
fail:
	sockfd_put(socket);
	return error;
}

void gm_connection_release(struct gm_connection *connection)
{
	if (connection->socket) {
		xa_erase(&gm_imported_sockets, (unsigned long)connection->socket->sk);
		sockfd_put(connection->socket);
		connection->socket = NULL;
	}
}

bool gm_connection_usable(const struct gm_connection *connection)
{
	struct socket *socket = connection->socket;
	struct sock *sk = socket ? socket->sk : NULL;

	return sk && !READ_ONCE(connection->unusable) &&
	       READ_ONCE(sk->sk_state) == TCP_ESTABLISHED;
}

static int gm_send(struct socket *socket, const void *input, size_t length,
		   unsigned long deadline, bool more, bool *attempted)
{
	while (length) {
		struct msghdr msg = { .msg_flags = MSG_NOSIGNAL | (more ? MSG_MORE : 0) };
		struct kvec bytes = { .iov_base = (void *)input, .iov_len = length };
		int sent;

		if (time_after_eq(jiffies, deadline))
			return -ETIMEDOUT;
		WRITE_ONCE(socket->sk->sk_sndtimeo, max_t(long, 1, (long)(deadline - jiffies)));
		if (attempted)
			*attempted = true;
		sent = kernel_sendmsg(socket, &msg, &bytes, 1, length);
		if (sent <= 0)
			return sent ? sent : -ECONNRESET;
		input = (const u8 *)input + sent;
		length -= sent;
	}
	return 0;
}

int gm_rpc_call(struct gm_rpc *rpc, struct gm_connection *connection,
		const struct gm_block_map *map, const struct gm_block_route *route,
		const char *token, enum gm_block_op op, u64 offset, void *payload,
		u32 length, unsigned long deadline, bool *write_uncertain)
{
	struct socket *socket = connection->socket;
	u8 request[GM_RANGE_BYTES] = "GAMJAR01\1\0";
	bool write = op == GM_BLOCK_WRITE || op == GM_BLOCK_WRITE_FUA;
	bool body_attempted = false;
	u32 framing = op == GM_BLOCK_LIMIT ? 11 :
		      op == GM_BLOCK_FLUSH ? GM_ACCESS_BYTES : GM_RANGE_BYTES;
	bool traced = rpc->trace_cookie && trace_gamja_block_owner_rpc_enabled();
	u64 started = traced ? ktime_get_ns() : 0;
	u64 owner_request = 0;
	u8 error_tag = 0;
	int header, error;

	if (time_after_eq(jiffies, deadline)) {
		error = -ETIMEDOUT;
		goto traced_result;
	}
	if (!gm_connection_usable(connection)) {
		WRITE_ONCE(connection->unusable, true);
		error = -ENOTCONN;
		goto traced_result;
	}
	request[10] = op;
	memcpy(request + 11, map->volume, 16);
	put_unaligned_le32(route->shard, request + 27);
	put_unaligned_le64(route->epoch, request + 31);
	put_unaligned_le64(map->generation, request + 39);
	memcpy(request + 47, map->writer, 16);
	put_unaligned_le64(offset, request + 63);
	put_unaligned_le32(length, request + 71);
	header = snprintf(rpc->request_header, sizeof(rpc->request_header),
		"POST /v1/block%s HTTP/1.1\r\nHost: gamja\r\nAuthorization: Bearer %s\r\n"
		"Content-Type: application/x-gamja-rpc\r\nContent-Length: %u\r\n\r\n",
		op == GM_BLOCK_READ ? "/read" : "", token, framing + (write ? length : 0));
	if (header >= sizeof(rpc->request_header)) {
		error = -EMSGSIZE;
		goto traced_result;
	}
	error = gm_send(socket, rpc->request_header, header, deadline, true, NULL);
	if (!error)
		error = gm_send(socket, request, framing, deadline, write, NULL);
	if (!error && write)
		error = gm_send(socket, payload, length, deadline, false, &body_attempted);
	if (!error) {
		struct gm_reply *reply = &rpc->reply;

		reply->socket = socket;
		reply->deadline = deadline;
		reply->pending = 0;
		reply->start = 0;
		reply->end = 0;
		reply->chunked = false;
		reply->final = false;
		reply->trace_owner = traced;
		if (traced)
			reply->owner_request = 0;
		error = gm_reply_receive(reply, op, payload, length);
		error_tag = reply->error_tag;
		if (traced)
			owner_request = reply->owner_request;
	}
	if (write_uncertain && write && (error_tag == GM_RPC_OUTCOME_UNKNOWN ||
					 (body_attempted && error && !error_tag)))
		*write_uncertain = true;
	if (error && !error_tag) {
		WRITE_ONCE(connection->unusable, true);
		kernel_sock_shutdown(socket, SHUT_RDWR);
	} else {
		connection->activity = jiffies;
	}
traced_result:
	if (traced) {
		u32 span = rpc->trace_span++;

		trace_gamja_block_owner_rpc(rpc->trace_cookie, span, route, op,
					   offset, length, owner_request, started,
					   ktime_get_ns() - started, error);
	}
	return error;
}
