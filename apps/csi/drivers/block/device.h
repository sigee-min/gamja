#ifndef GAMJA_BLOCK_DEVICE_H
#define GAMJA_BLOCK_DEVICE_H

#include "map.h"

#define GM_BLOCK_DEVICES 32

struct gm_device;

int gm_device_system_init(void);
void gm_device_system_exit(void);
struct gm_device *gm_device_add(int major, u32 minor, const gm_u8 *image, size_t image_len,
				const int *fds, u32 nr_fds, const char *token);
int gm_device_remove(struct gm_device *device);
int gm_device_pause(struct gm_device *device);
int gm_device_hold(struct gm_device *device);
int gm_device_resume(struct gm_device *device);
int gm_device_hold_lane(struct gm_device *device, u32 lane);
int gm_device_resume_lane(struct gm_device *device, u32 lane);
int gm_device_rebind_lane(struct gm_device *device, u32 lane, const gm_u8 *image,
			  size_t image_len, int fd, const char *token);
int gm_device_match_grant(struct gm_device *device, const struct gm_block_map *grant);
int gm_device_rebind(struct gm_device *device, const gm_u8 *image, size_t image_len,
		     const int *fds, u32 nr_fds, const char *token);

#endif
