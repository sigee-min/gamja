#include <linux/blkdev.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/err.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "control.h"
#include "device.h"
#include "rpc.h"

static struct gm_device *gm_devices[GM_BLOCK_DEVICES];
static DEFINE_MUTEX(gm_devices_lock);
static int gm_major;

static struct gm_block_map *gm_decode_grant(const u8 *image, size_t len)
{
	struct gm_block_map *grant = kzalloc(sizeof(*grant), GFP_KERNEL);
	int error;

	if (!grant)
		return ERR_PTR(-ENOMEM);
	error = gm_block_map_decode(image, len, grant);
	if (error) {
		kfree(grant);
		return ERR_PTR(error);
	}
	return grant;
}

static int gm_find_grant(const struct gm_block_map *grant)
{
	u32 index;

	for (index = 0; index < GM_BLOCK_DEVICES; index++) {
		int match;

		if (!gm_devices[index])
			continue;
		match = gm_device_match_grant(gm_devices[index], grant);
		if (match)
			return match < 0 ? match : (int)index;
	}
	return -ENOENT;
}

static struct gm_block_map *gm_user_grant(const struct gamja_block_grant *args, bool scoped_lane)
{
	struct gm_block_map *grant;
	u8 *image;

	if (!args->map_bytes || args->map_bytes > GM_BLOCK_MAP_IMAGE_MAX ||
	    (!scoped_lane && args->lane) || args->lane >= GM_BLOCK_MAP_MAX_ROUTES)
		return ERR_PTR(-EINVAL);
	image = memdup_user(u64_to_user_ptr(args->map), args->map_bytes);
	if (IS_ERR(image))
		return ERR_CAST(image);
	grant = gm_decode_grant(image, args->map_bytes);
	kfree(image);
	return grant;
}

static int gm_apply_grant(struct gamja_block_attach args, bool rebind,
			  const struct gm_block_map *previous, int lane)
{
	struct gm_device *device;
	struct gm_block_map *grant = NULL;
	int fds[GM_BLOCK_MAP_MAX_ROUTES];
	u8 *image;
	char *token;
	u32 i;
	int error, index;

	if (args.index >= GM_BLOCK_DEVICES || !args.map_bytes ||
	    args.map_bytes > GM_BLOCK_MAP_IMAGE_MAX ||
	    (lane < 0 ? args.nr_sockets < 2 : args.nr_sockets != 1) ||
	    args.nr_sockets > GM_BLOCK_MAP_MAX_ROUTES || !args.token_bytes ||
	    args.token_bytes > GM_BLOCK_TOKEN_MAX)
		return -EINVAL;
	if (copy_from_user(fds, u64_to_user_ptr(args.sockets), args.nr_sockets * sizeof(fds[0])))
		return -EFAULT;
	image = memdup_user(u64_to_user_ptr(args.map), args.map_bytes);
	if (IS_ERR(image))
		return PTR_ERR(image);
	token = memdup_user_nul(u64_to_user_ptr(args.token), args.token_bytes);
	if (IS_ERR(token)) {
		error = PTR_ERR(token);
		goto free_image;
	}
	for (i = 0; i < args.token_bytes; i++) {
		if (token[i] < '!' || token[i] > '~') {
			error = -EINVAL;
			goto free_token;
		}
	}
	if (!rebind) {
		grant = gm_decode_grant(image, args.map_bytes);
		if (IS_ERR(grant)) {
			error = PTR_ERR(grant);
			goto free_token;
		}
	}
	mutex_lock(&gm_devices_lock);
	if (rebind) {
		index = previous ? gm_find_grant(previous) : (int)args.index;
		if (index < 0)
			error = index;
		else if (!gm_devices[index])
			error = -ENOENT;
		else if (lane >= 0)
			error = gm_device_rebind_lane(gm_devices[index], lane, image,
						      args.map_bytes, fds[0], token);
		else
			error = gm_device_rebind(gm_devices[index], image, args.map_bytes,
						 fds, args.nr_sockets, token);
	} else {
		error = gm_find_grant(grant);
		if (error >= 0) {
			error = -EEXIST;
		} else if (error == -ENOENT) {
			if (gm_devices[args.index]) {
				error = -EBUSY;
			} else {
				device = gm_device_add(gm_major, args.index, image, args.map_bytes,
						       fds, args.nr_sockets, token);
				error = PTR_ERR_OR_ZERO(device);
				if (!error)
					gm_devices[args.index] = device;
			}
		}
	}
	mutex_unlock(&gm_devices_lock);
	kfree(grant);
free_token:
	kfree_sensitive(token);
free_image:
	kfree(image);
	return error;
}

static int gm_attach(void __user *argument, unsigned int cmd)
{
	struct gamja_block_attach args;
	struct gamja_block_rebind update;
	struct gm_block_map *previous;
	bool scoped_lane = cmd == GAMJA_BLOCK_REBIND_LANE;
	int error;

	if (cmd != GAMJA_BLOCK_REBIND_GRANT && !scoped_lane) {
		if (copy_from_user(&args, argument, sizeof(args)))
			return -EFAULT;
		return gm_apply_grant(args, cmd == GAMJA_BLOCK_REBIND, NULL, -1);
	}
	if (copy_from_user(&update, argument, sizeof(update)))
		return -EFAULT;
	previous = gm_user_grant(&update.previous, scoped_lane);
	if (IS_ERR(previous))
		return PTR_ERR(previous);
	error = gm_apply_grant(update.next, true, previous,
			       scoped_lane ? (int)update.previous.lane : -1);
	kfree(previous);
	return error;
}

static int gm_manage_grant(void __user *argument, unsigned int cmd)
{
	struct gamja_block_grant args;
	struct gm_block_map *grant;
	int index, error;

	if (copy_from_user(&args, argument, sizeof(args)))
		return -EFAULT;
	grant = gm_user_grant(&args, cmd == GAMJA_BLOCK_HOLD_LANE || cmd == GAMJA_BLOCK_RESUME_LANE);
	if (IS_ERR(grant))
		return PTR_ERR(grant);
	mutex_lock(&gm_devices_lock);
	index = gm_find_grant(grant);
	error = index;
	if (index >= 0) {
		switch (cmd) {
		case GAMJA_BLOCK_DETACH_GRANT:
			error = gm_device_remove(gm_devices[index]);
			if (!error)
				gm_devices[index] = NULL;
			break;
		case GAMJA_BLOCK_HOLD_GRANT:
			error = gm_device_hold(gm_devices[index]);
			break;
		case GAMJA_BLOCK_RESUME_GRANT:
			error = gm_device_resume(gm_devices[index]);
			break;
		case GAMJA_BLOCK_HOLD_LANE:
			error = gm_device_hold_lane(gm_devices[index], args.lane);
			break;
		case GAMJA_BLOCK_RESUME_LANE:
			error = gm_device_resume_lane(gm_devices[index], args.lane);
			break;
		}
	}
	mutex_unlock(&gm_devices_lock);
	kfree(grant);
	return error;
}

static int gm_manage_device(unsigned int cmd, void __user *argument)
{
	u32 index;
	int error = -ENOENT;

	if (get_user(index, (u32 __user *)argument))
		return -EFAULT;
	if (index >= GM_BLOCK_DEVICES)
		return -EINVAL;
	mutex_lock(&gm_devices_lock);
	if (gm_devices[index]) {
		switch (cmd) {
		case GAMJA_BLOCK_PAUSE:
			error = gm_device_pause(gm_devices[index]);
			break;
		case GAMJA_BLOCK_RESUME:
			error = gm_device_resume(gm_devices[index]);
			break;
		default:
			error = gm_device_remove(gm_devices[index]);
			if (!error)
				gm_devices[index] = NULL;
		}
	}
	mutex_unlock(&gm_devices_lock);
	return error;
}

static long gm_ioctl(struct file *file, unsigned int cmd, unsigned long argument)
{
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	switch (cmd) {
	case GAMJA_BLOCK_ATTACH:
	case GAMJA_BLOCK_REBIND:
	case GAMJA_BLOCK_REBIND_GRANT:
	case GAMJA_BLOCK_REBIND_LANE:
		return gm_attach((void __user *)argument, cmd);
	case GAMJA_BLOCK_DETACH:
	case GAMJA_BLOCK_PAUSE:
	case GAMJA_BLOCK_RESUME:
		return gm_manage_device(cmd, (void __user *)argument);
	case GAMJA_BLOCK_FIND:
	case GAMJA_BLOCK_DETACH_GRANT:
	case GAMJA_BLOCK_HOLD_GRANT:
	case GAMJA_BLOCK_RESUME_GRANT:
	case GAMJA_BLOCK_HOLD_LANE:
	case GAMJA_BLOCK_RESUME_LANE:
		return gm_manage_grant((void __user *)argument, cmd);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations gm_control_ops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = gm_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static struct miscdevice gm_control = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "gamja-block-control",
	.fops = &gm_control_ops,
	.mode = 0600,
};

static int __init gm_init(void)
{
	int error;

	error = gm_device_system_init();
	if (error)
		return error;
	gm_major = register_blkdev(0, "gamja");
	if (gm_major < 0) {
		gm_device_system_exit();
		return gm_major;
	}
	error = misc_register(&gm_control);
	if (error) {
		unregister_blkdev(gm_major, "gamja");
		gm_device_system_exit();
	}
	return error;
}

static void __exit gm_exit(void)
{
	u32 index;

	misc_deregister(&gm_control);
	for (index = 0; index < GM_BLOCK_DEVICES; index++) {
		if (gm_devices[index])
			gm_device_remove(gm_devices[index]);
	}
	unregister_blkdev(gm_major, "gamja");
	gm_device_system_exit();
}

module_init(gm_init);
module_exit(gm_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Gamja direct authenticated Block I/O");
