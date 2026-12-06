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
#include <linux/file.h> // Untuk fdget
#include <asm/cacheflush.h>
#include <asm/ptrace.h>

extern unsigned long kallsyms_lookup_name(const char *name);
unsigned long **sys_call_table;

// Pointer fungsi asli
asmlinkage long (*original_read)(const struct pt_regs *regs);
asmlinkage long (*original_pread64)(const struct pt_regs *regs);
asmlinkage long (*original_uname)(const struct pt_regs *regs);

// Module Parameters
static int target_uid = -1;
static char param_brand[32] = "TECNO";
static char param_model[64] = "TECNO SPARK 10";
static char param_android[8] = "12";
static char param_kernel[64] = "4.19.191-perf";

module_param(target_uid, int, 0644);
module_param_string(brand, param_brand, 32, 0644);
module_param_string(model, param_model, 64, 0644);
module_param_string(android, param_android, 8, 0644);
module_param_string(kernel, param_kernel, 64, 0644);

// Alokasi memori global, hanya diisi 1x saat init
static char *fake_build_prop = NULL;

static void enable_write(void) { set_memory_rw((unsigned long)sys_call_table, 1); }
static void disable_write(void) { set_memory_ro((unsigned long)sys_call_table, 1); }

// Cek UID (Aman untuk Multithreading)
static bool is_target_app(void) {
    return (target_uid != -1 && current_uid().val == target_uid);
}

// ==========================================
// LOGIKA PEMBACAAN (ANTI UNDERFLOW & UAF)
// ==========================================
static long inject_fake_prop(struct file *file, char __user *buf, size_t count, loff_t offset) {
    size_t len = strlen(fake_build_prop);
    
    // FIX BUG 2: Integer Underflow
    if (offset >= len) return 0; 
    
    size_t available = len - offset;
    if (count > available) count = available;
    
    if (copy_to_user(buf, fake_build_prop + offset, count)) return -EFAULT;
    return count;
}

// HOOK READ (Syscall 63)
asmlinkage long hooked_read(const struct pt_regs *regs)
{
    if (is_target_app() && fake_build_prop != NULL) {
        unsigned int fd = (unsigned int)regs->regs[0];
        char __user *buf = (char __user *)regs->regs[1];
        size_t count = (size_t)regs->regs[2];

        struct fd f = fdget(fd);
        if (f.file && strstr(f.file->f_path.dentry->d_name.name, "build.prop")) {
            loff_t offset = f.file->f_pos;
            long ret = inject_fake_prop(f.file, buf, count, offset);
            if (ret > 0) f.file->f_pos += ret;
            fdput(f);
            return ret;
        }
        if (f.file) fdput(f);
    }
    return original_read(regs);
}

// HOOK PREAD64 (Syscall 67) - FIX BUG 3
asmlinkage long hooked_pread64(const struct pt_regs *regs)
{
    if (is_target_app() && fake_build_prop != NULL) {
        unsigned int fd = (unsigned int)regs->regs[0];
        char __user *buf = (char __user *)regs->regs[1];
        size_t count = (size_t)regs->regs[2];
        loff_t offset = (loff_t)regs->regs[3]; // Posisi baca spesifik

        struct fd f = fdget(fd);
        if (f.file && strstr(f.file->f_path.dentry->d_name.name, "build.prop")) {
            long ret = inject_fake_prop(f.file, buf, count, offset);
            fdput(f);
            return ret;
        }
        if (f.file) fdput(f);
    }
    return original_pread64(regs);
}

// HOOK UNAME (Syscall 160)
asmlinkage long hooked_uname(const struct pt_regs *regs)
{
    long ret = original_uname(regs);
    if (ret == 0 && is_target_app()) {
        struct new_utsname __user *name = (struct new_utsname __user *)regs->regs[0];
        if (copy_to_user(name->release, param_kernel, strlen(param_kernel) + 1)) {
            return -EFAULT;
        }
    }
    return ret;
}

static int __init kernel_spoofer_init(void)
{
    sys_call_table = (unsigned long **)kallsyms_lookup_name("sys_call_table");
    if (!sys_call_table) return -EINVAL;
    
    // FIX BUG 1: Generate data HANYA SEKALI di sini (No UAF)
    fake_build_prop = kmalloc(2048, GFP_KERNEL);
    if (fake_build_prop) {
        memset(fake_build_prop, 0, 2048);
        snprintf(fake_build_prop, 2048,
            "ro.product.brand=%s\n"
            "ro.product.model=%s\n"
            "ro.product.manufacturer=%s\n"
            "ro.build.version.release=%s\n"
            "ro.build.fingerprint=%s/%s/%s:%s/SP1A.210812.016/123456:user/release-keys\n",
            param_brand, param_model, param_brand, param_android, 
            param_brand, param_model, param_model, param_android);
    }
    
    enable_write();
    // arm64 syscall: read=63, pread64=67, uname=160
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
