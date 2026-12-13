#ifndef GAMJA_BLOCK_CONTROL_H
#define GAMJA_BLOCK_CONTROL_H

#include <linux/ioctl.h>
#include <linux/types.h>

struct gamja_block_attach {
	__aligned_u64 map;
	__aligned_u64 sockets;
	__aligned_u64 token;
	__u32 map_bytes;
	__u32 nr_sockets;
	__u32 token_bytes;
	__u32 index;
};

struct gamja_block_grant {
	__aligned_u64 map;
	__u32 map_bytes;
	__u32 lane; /* Zero for whole-device commands. */
};

struct gamja_block_rebind {
	struct gamja_block_grant previous;
	struct gamja_block_attach next;
};

#define GAMJA_BLOCK_ATTACH _IOW('G', 0x01, struct gamja_block_attach)
#define GAMJA_BLOCK_DETACH _IOW('G', 0x02, __u32)
#define GAMJA_BLOCK_PAUSE _IOW('G', 0x03, __u32)
#define GAMJA_BLOCK_REBIND _IOW('G', 0x04, struct gamja_block_attach)
#define GAMJA_BLOCK_RESUME _IOW('G', 0x05, __u32)
#define GAMJA_BLOCK_FIND _IOW('G', 0x06, struct gamja_block_grant)
#define GAMJA_BLOCK_DETACH_GRANT _IOW('G', 0x07, struct gamja_block_grant)
#define GAMJA_BLOCK_HOLD_GRANT _IOW('G', 0x08, struct gamja_block_grant)
#define GAMJA_BLOCK_RESUME_GRANT _IOW('G', 0x09, struct gamja_block_grant)
#define GAMJA_BLOCK_REBIND_GRANT _IOW('G', 0x0a, struct gamja_block_rebind)
#define GAMJA_BLOCK_HOLD_LANE _IOW('G', 0x0b, struct gamja_block_grant)
#define GAMJA_BLOCK_RESUME_LANE _IOW('G', 0x0c, struct gamja_block_grant)
#define GAMJA_BLOCK_REBIND_LANE _IOW('G', 0x0d, struct gamja_block_rebind)

#endif
