/* CSI connection manager. No I/O pump remains after handing sockets to the kernel. */
#include "control.h"
#include "map.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static size_t load(const char *path, void *target, size_t limit)
{
	FILE *file = fopen(path, "rb");
	size_t count;

	if (!file) {
		perror(path);
		exit(1);
	}
	count = fread(target, 1, limit, file);
	if (ferror(file) || fgetc(file) != EOF || ferror(file)) {
		fprintf(stderr, "cannot read bounded fixture input\n");
		exit(1);
	}
	fclose(file);
	return count;
}

static int connect_lane(SSL_CTX *context, const struct gm_block_route *route)
{
	const int family = route->family == 4 ? AF_INET : AF_INET6;
	struct sockaddr_in address4 = { .sin_family = AF_INET, .sin_port = htons(route->port) };
	struct sockaddr_in6 address6 = {
		.sin6_family = AF_INET6, .sin6_port = htons(route->port),
		.sin6_scope_id = route->scope, .sin6_flowinfo = htonl(route->flow),
	};
	char name[INET6_ADDRSTRLEN];
	const int nodelay = 1;
	int fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
	SSL *ssl = SSL_new(context);

	if (fd < 0 || !ssl || !inet_ntop(family, route->address, name, sizeof(name)))
		goto fail;
	/* Do not hold a WRITE's remaining TLS bytes behind the peer's delayed ACK. */
	if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay))) {
		perror("set Block owner TCP_NODELAY");
		goto fail;
	}
	memcpy(&address4.sin_addr, route->address, 4);
	memcpy(&address6.sin6_addr, route->address, 16);
	if (connect(fd, family == AF_INET ? (struct sockaddr *)&address4 : (struct sockaddr *)&address6,
		    family == AF_INET ? sizeof(address4) : sizeof(address6)) ||
	    !SSL_set_fd(ssl, fd) || !X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), name) ||
	    SSL_connect(ssl) != 1 || SSL_get_verify_result(ssl) != X509_V_OK)
		goto fail;
	if (!BIO_get_ktls_send(SSL_get_wbio(ssl)) || !BIO_get_ktls_recv(SSL_get_rbio(ssl))) {
		fprintf(stderr, "kTLS is unavailable in one or both directions\n");
		SSL_free(ssl);
		close(fd);
		return -2;
	}
	if (SSL_pending(ssl) || SSL_has_pending(ssl)) {
		fprintf(stderr, "kTLS handoff requires an empty TLS input buffer\n");
		goto fail;
	}
	/* SSL_set_fd uses a non-owning BIO. Do not send a TLS close_notify at handoff. */
	SSL_free(ssl);
	return fd;
fail:
	ERR_print_errors_fp(stderr);
	SSL_free(ssl);
	if (fd >= 0)
		close(fd);
	return -1;
}

static int existing(int control, unsigned long command, const gm_u8 *map, size_t len,
		    unsigned int lane)
{
	struct gamja_block_grant grant = {
		.map = (uintptr_t)map, .map_bytes = len, .lane = lane,
	};

	return ioctl(control, command, &grant);
}

/* Exit 3 means no device. Exit 4 means the authenticated connection lacks kTLS. */
int main(int argc, char **argv)
{
	const char *action = argc > 1 ? argv[1] : "";
	struct gamja_block_attach attach = {};
	struct gamja_block_rebind update = {};
	gm_u8 previous[GM_BLOCK_MAP_IMAGE_MAX];
	gm_u8 image[GM_BLOCK_MAP_IMAGE_MAX];
	char token[1026];
	struct gm_block_map map;
	int fds[GM_BLOCK_MAP_MAX_ROUTES];
	int result = 1, control, index;
	unsigned int count = 0;
	SSL_CTX *tls = NULL;

	bool rebind_lane = !strcmp(action, "rebind-lane");
	bool opens = !strcmp(action, "open");
	bool rebind = rebind_lane || !strcmp(action, "rebind");
	bool scoped = rebind_lane;
	unsigned int lane = 0;
	int expected;
	unsigned long command = 0;
	int map_arg = rebind ? 3 : 2;

	if (!strcmp(action, "detach-grant"))
		command = GAMJA_BLOCK_DETACH_GRANT;
	else if (!strcmp(action, "hold"))
		command = GAMJA_BLOCK_HOLD_GRANT;
	else if (!strcmp(action, "resume"))
		command = GAMJA_BLOCK_RESUME_GRANT;
	else if (!strcmp(action, "hold-lane"))
		command = GAMJA_BLOCK_HOLD_LANE;
	else if (!strcmp(action, "resume-lane"))
		command = GAMJA_BLOCK_RESUME_LANE;

	scoped |= command == GAMJA_BLOCK_HOLD_LANE || command == GAMJA_BLOCK_RESUME_LANE;
	expected = (rebind ? 8 : opens ? 7 : 3) + scoped;
	if (argc != expected || (!rebind && !opens && !command && strcmp(action, "find"))) {
		fprintf(stderr, "usage: %s open MAP TOKEN CA CERT KEY | rebind OLD MAP TOKEN CA CERT KEY | rebind-lane OLD MAP TOKEN CA CERT KEY LANE | find/hold/resume/detach-grant MAP | hold-lane/resume-lane MAP LANE\n", argv[0]);
		return 1;
	}
	if (scoped) {
		char *end;
		unsigned long value = strtoul(argv[argc - 1], &end, 10);

		if (end == argv[argc - 1] || *end || value >= GM_BLOCK_MAP_MAX_ROUTES)
			return 1;
		lane = value;
	}
	alarm(40);
	attach.map_bytes = load(argv[map_arg], image, sizeof(image));
	if (gm_block_map_decode(image, attach.map_bytes, &map))
		return 1;
	if (scoped && lane >= map.nr_routes)
		return 1;
	if (rebind) {
		update.previous.map = (uintptr_t)previous;
		update.previous.map_bytes = load(argv[2], previous, sizeof(previous));
		update.previous.lane = lane;
	}
	control = open("/dev/gamja-block-control", O_RDWR | O_CLOEXEC);
	if (control < 0) {
		if (strcmp(action, "open") && (errno == ENOENT || errno == ENODEV || errno == ENXIO))
			return 3;
		perror("open Gamja control");
		return 1;
	}
	if (command) {
		if (existing(control, command, image, attach.map_bytes, lane) < 0) {
			result = errno == ENOENT ? 3 : 1;
			if (result != 3)
				perror(action);
		} else {
			result = 0;
		}
		goto done;
	}

	if (!rebind) {
		index = existing(control, GAMJA_BLOCK_FIND, image, attach.map_bytes, 0);
		if (index >= 0)
			goto found;
		if (errno != ENOENT) {
			perror("find Gamja grant");
			goto done;
		}
		if (!strcmp(action, "find")) {
			result = 3;
			goto done;
		}
	}

	attach.token_bytes = load(argv[map_arg + 1], token, sizeof(token));
	while (attach.token_bytes &&
	       (token[attach.token_bytes - 1] == '\n' || token[attach.token_bytes - 1] == '\r'))
		attach.token_bytes--;
	if (!attach.token_bytes || attach.token_bytes > 1024)
		goto done;

	tls = SSL_CTX_new(TLS_client_method());
	if (!tls)
		goto done;
	SSL_CTX_set_verify(tls, SSL_VERIFY_PEER, NULL);
	SSL_CTX_set_options(tls, SSL_OP_ENABLE_KTLS | SSL_OP_NO_RENEGOTIATION);
	if (!SSL_CTX_set_min_proto_version(tls, TLS1_2_VERSION) ||
	    !SSL_CTX_set_max_proto_version(tls, TLS1_2_VERSION) ||
	    !SSL_CTX_load_verify_locations(tls, argv[map_arg + 2], NULL) ||
	    !SSL_CTX_use_certificate_chain_file(tls, argv[map_arg + 3]) ||
	    !SSL_CTX_use_PrivateKey_file(tls, argv[map_arg + 4], SSL_FILETYPE_PEM)) {
		ERR_print_errors_fp(stderr);
		goto done;
	}
	while (count < (rebind_lane ? 1 : map.nr_routes)) {
		fds[count] = connect_lane(tls, &map.route[rebind_lane ? lane : count]);
		if (fds[count] < 0) {
			if (fds[count] == -2)
				result = 4;
			goto done;
		}
		count++;
	}
	attach.map = (uintptr_t)image;
	attach.sockets = (uintptr_t)fds;
	attach.token = (uintptr_t)token;
	attach.nr_sockets = count;
	if (rebind) {
		update.next = attach;
		if (ioctl(control, rebind_lane ? GAMJA_BLOCK_REBIND_LANE : GAMJA_BLOCK_REBIND_GRANT, &update))
			perror("rebind Gamja volume");
		else
			result = 0;
		goto done;
	}
	for (index = 0; index < 32; index++) {
		attach.index = index;
		if (!ioctl(control, GAMJA_BLOCK_ATTACH, &attach))
			goto found;
		if (errno != EBUSY)
			break;
	}
	if (errno == EEXIST) {
		index = existing(control, GAMJA_BLOCK_FIND, image, attach.map_bytes, 0);
		if (index >= 0)
			goto found;
	}
	if (errno == EPROTONOSUPPORT)
		result = 4;
	perror("attach Gamja volume");
	goto done;
found:
	printf("%d\n", index);
	result = 0;
done:
	while (count)
		close(fds[--count]);
	close(control);
	SSL_CTX_free(tls);
	OPENSSL_cleanse(token, sizeof(token));
	return result;
}
