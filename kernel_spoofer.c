#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/syscalls.h>
#include <linux/utsname.h>
#include <linux/string.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/file.h>
#include <asm/cacheflush.h>
#include <asm/ptrace.h>

extern unsigned long kallsyms_lookup_name(const char *name);
unsigned long **sys_call_table;

asmlinkage long (*original_read)(const struct pt_regs *regs);
asmlinkage long (*original_pread64)(const struct pt_regs *regs);
asmlinkage long (*original_uname)(const struct pt_regs *regs);

// --- Parameter Lengkap dari Skrip Manager ---
static int target_uid = -1;
static char p_brand[32] = "TECNO";
static char p_model[64] = "TECNO SPARK 10";
static char p_device[32] = "TECNO-KI5";
static char p_android[8] = "12";
static char p_kernel[64] = "4.19.191-perf";
static char p_build_id[32] = "SP1A.210812.016";
static char p_inc[64] = "220512V34";
static char p_sec_patch[16] = "2022-10-05";
static char p_fingerprint[256] = "TECNO/TECNO-KI5/TECNO:12/SP1A.210812.016/220512V34:user/release-keys";
static char p_desc[128] = "TECNO-KI5-user 12 SP1A.210812.016 220512V34 release-keys";

module_param(target_uid, int, 0644);
module_param_string(brand, p_brand, 32, 0644);
module_param_string(model, p_model, 64, 0644);
module_param_string(device, p_device, 32, 0644);
module_param_string(android, p_android, 8, 0644);
module_param_string(kernel_ver, p_kernel, 64, 0644);
module_param_string(build_id, p_build_id, 32, 0644);
module_param_string(incremental, p_inc, 64, 0644);
module_param_string(security_patch, p_sec_patch, 16, 0644);
module_param_string(fingerprint, p_fingerprint, 256, 0644);
module_param_string(description, p_desc, 128, 0644);

static char *fake_build_prop = NULL;

static void enable_write(void) { set_memory_rw((unsigned long)sys_call_table, 1); }
static void disable_write(void) { set_memory_ro((unsigned long)sys_call_table, 1); }

static bool is_target_app(void) {
    return (target_uid != -1 && current_uid().val == target_uid);
}

static long inject_fake_prop(char __user *buf, size_t count, loff_t offset) {
    size_t len = strlen(fake_build_prop);
    if (offset >= len) return 0; 
    size_t available = len - offset;
    if (count > available) count = available;
    if (copy_to_user(buf, fake_build_prop + offset, count)) return -EFAULT;
    return count;
}

asmlinkage long hooked_read(const struct pt_regs *regs)
{
    if (is_target_app() && fake_build_prop != NULL) {
        unsigned int fd = (unsigned int)regs->regs[0];
        char __user *buf = (char __user *)regs->regs[1];
        size_t count = (size_t)regs->regs[2];

        struct fd f = fdget(fd);
        if (f.file && strstr(f.file->f_path.dentry->d_name.name, "build.prop")) {
            loff_t offset = f.file->f_pos;
            long ret = inject_fake_prop(buf, count, offset);
            if (ret > 0) f.file->f_pos += ret;
            fdput(f);
            return ret;
        }
        if (f.file) fdput(f);
    }
    return original_read(regs);
}

asmlinkage long hooked_pread64(const struct pt_regs *regs)
{
    if (is_target_app() && fake_build_prop != NULL) {
        unsigned int fd = (unsigned int)regs->regs[0];
        char __user *buf = (char __user *)regs->regs[1];
        size_t count = (size_t)regs->regs[2];
        loff_t offset = (loff_t)regs->regs[3];

        struct fd f = fdget(fd);
        if (f.file && strstr(f.file->f_path.dentry->d_name.name, "build.prop")) {
            long ret = inject_fake_prop(buf, count, offset);
            fdput(f);
            return ret;
        }
        if (f.file) fdput(f);
    }
    return original_pread64(regs);
}

asmlinkage long hooked_uname(const struct pt_regs *regs)
{
    long ret = original_uname(regs);
    if (ret == 0 && is_target_app()) {
        struct new_utsname __user *name = (struct new_utsname __user *)regs->regs[0];
        if (copy_to_user(name->release, p_kernel, strlen(p_kernel) + 1)) {
            return -EFAULT;
        }
    }
    return ret;
}

static int __init kernel_spoofer_init(void)
{
    sys_call_table = (unsigned long **)kallsyms_lookup_name("sys_call_table");
    if (!sys_call_table) return -EINVAL;
    
    fake_build_prop = kmalloc(4096, GFP_KERNEL);
    if (fake_build_prop) {
        memset(fake_build_prop, 0, 4096);
        // MEMBANGUN FILE BUILD.PROP RAKSASA DI RAM
        snprintf(fake_build_prop, 4096,
            "ro.build.id=%s\n"
            "ro.build.display.id=%s.%s\n"
            "ro.build.version.incremental=%s\n"
            "ro.build.version.sdk=31\n"
            "ro.build.version.release=%s\n"
            "ro.build.version.security_patch=%s\n"
            "ro.build.fingerprint=%s\n"
            "ro.build.description=%s\n"
            "ro.product.brand=%s\n"
            "ro.product.model=%s\n"
            "ro.product.device=%s\n"
            "ro.product.name=%s\n"
            "ro.product.manufacturer=%s\n"
            "ro.product.system.brand=%s\n"
            "ro.product.system.model=%s\n"
            "ro.product.system.device=%s\n"
            "ro.product.vendor.brand=%s\n"
            "ro.product.vendor.model=%s\n"
            "ro.product.vendor.device=%s\n"
            "ro.product.product.brand=%s\n"
            "ro.product.product.model=%s\n"
            "ro.system.build.fingerprint=%s\n"
            "ro.vendor.build.fingerprint=%s\n"
            "ro.product.build.fingerprint=%s\n"
            "ro.odm.build.fingerprint=%s\n"
            "ro.system_ext.build.fingerprint=%s\n",
            p_build_id, p_build_id, p_inc, p_inc, p_android, p_sec_patch,
            p_fingerprint, p_desc,
            p_brand, p_model, p_device, p_device, p_brand, 
            p_brand, p_model, p_device, 
            p_brand, p_model, p_device, 
            p_brand, p_model,
            p_fingerprint, p_fingerprint, p_fingerprint, p_fingerprint, p_fingerprint);
    }
    
    enable_write();
    original_read = (void *)sys_call_table[63];
    sys_call_table[63] = (unsigned long *)hooked_read;
    original_pread64 = (void *)sys_call_table[67];
    sys_call_table[67] = (unsigned long *)hooked_pread64;
    original_uname = (void *)sys_call_table[160];
    sys_call_table[160] = (unsigned long *)hooked_uname;
    disable_write();
    
    return 0;
}

static void __exit kernel_spoofer_exit(void)
{
    enable_write();
    if (sys_call_table) {
        if (original_read) sys_call_table[63] = (unsigned long *)original_read;
        if (original_pread64) sys_call_table[67] = (unsigned long *)original_pread64;
        if (original_uname) sys_call_table[160] = (unsigned long *)original_uname;
    }
    disable_write();
    if (fake_build_prop) kfree(fake_build_prop);
}

module_init(kernel_spoofer_init);
module_exit(kernel_spoofer_exit);
MODULE_LICENSE("GPL");
