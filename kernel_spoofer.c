#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/syscalls.h>
#include <linux/utsname.h>
#include <linux/string.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/kobject.h>

extern unsigned long kallsyms_lookup_name(const char *name);
unsigned long **sys_call_table;

// Pointer fungsi asli
asmlinkage long (*original_uname)(struct new_utsname __user *name);
asmlinkage long (*original_openat)(int dfd, const char __user *filename, int flags, umode_t mode);
asmlinkage long (*original_read)(unsigned int fd, char __user *buf, size_t count);
asmlinkage long (*original_close)(unsigned int fd);
asmlinkage long (*original_faccessat)(int dfd, const char __user *filename, int mode, int flags);

// Variabel global
static char *fake_build_prop = NULL;
static int fake_fd = -1;
static int read_offset = 0; // Untuk melacak posisi baca file

static inline void write_cr0_forced(unsigned long val) {
    unsigned long __force_order;
    asm volatile("mov %0, %%cr0" : "+r"(val) : : "memory");
}
static inline void disable_wp(void) { write_cr0_forced(read_cr0() & (~0x10000)); }
static inline void enable_wp(void) { write_cr0_forced(read_cr0() | 0x10000); }

// ==========================================
// FUNGSI PEMBACA PROFIL DARI MANAGER.SH
// ==========================================
static void load_fake_props(void) {
    struct file *fp;
    mm_segment_t fs;
    loff_t pos = 0;
    
    char s_brand[32] = "TECNO";
    char s_model[64] = "TECNO SPARK 10";
    char s_kernel[64] = "4.19.191-perf";
    char s_android[8] = "12";

    fp = filp_open("/data/local/tmp/spoof_profile.txt", O_RDONLY, 0);
    if (!IS_ERR(fp)) {
        char buf[256] = {0};
        fs = get_fs(); set_fs(KERNEL_DS);
        kernel_read(fp, buf, sizeof(buf)-1, &pos);
        set_fs(fs); filp_close(fp, NULL);
        
        char *token = strsep(&buf, "|");
        if (token) strncpy(s_brand, token, sizeof(s_brand)-1);
        token = strsep(&buf, "|");
        if (token) strncpy(s_model, token, sizeof(s_model)-1);
        token = strsep(&buf, "|");
        if (token) strncpy(s_kernel, token, sizeof(s_kernel)-1);
        token = strsep(&buf, "|");
        if (token) strncpy(s_android, token, sizeof(s_android)-1);
    }

    if (fake_build_prop) kfree(fake_build_prop);
    fake_build_prop = kmalloc(2048, GFP_KERNEL);
    
    if (fake_build_prop) {
        memset(fake_build_prop, 0, 2048);
        snprintf(fake_build_prop, 2048,
            "ro.product.brand=%s\n"
            "ro.product.model=%s\n"
            "ro.build.version.release=%s\n"
            "ro.build.fingerprint=%s/%s/%s:%s/SP1A.210812.016/123456:user/release-keys\n",
            s_brand, s_model, s_android, s_brand, s_model, s_model, s_android);
    }
}

// ==========================================
// HOOK 1: UNAME (VERSI KERNEL)
// ==========================================
asmlinkage long hooked_uname(struct new_utsname __user *name)
{
    long ret = original_uname(name);
    if (ret == 0) {
        char k_ver[64] = "4.19.191-perf";
        struct file *fp;
        mm_segment_t fs;
        loff_t pos = 0;
        fp = filp_open("/data/local/tmp/spoof_profile.txt", O_RDONLY, 0);
        if (!IS_ERR(fp)) {
            char buf[256] = {0};
            fs = get_fs(); set_fs(KERNEL_DS);
            kernel_read(fp, buf, sizeof(buf)-1, &pos);
            set_fs(fs); filp_close(fp, NULL);
            char *token = strsep(&buf, "|");
            token = strsep(&buf, "|");
            token = strsep(&buf, "|");
            if (token) strncpy(k_ver, token, sizeof(k_ver)-1);
        }
        if (copy_to_user(name->release, k_ver, strlen(k_ver) + 1)) return -EFAULT;
    }
    return ret;
}

// ==========================================
// HOOK 2: FACCESSAT (SEMBUNYIKAN ROOT)
// ==========================================
asmlinkage long hooked_faccessat(int dfd, const char __user *filename, int mode, int flags)
{
    char kfilename[256];
    if (copy_from_user(kfilename, filename, sizeof(kfilename)) == 0) {
        // Jika mencari file root, pura-pura tidak ada (File Not Found)
        if (strstr(kfilename, "su") || strstr(kfilename, "magisk") || strstr(kfilename, "ksu")) {
            return -ENOENT;
        }
    }
    return original_faccessat(dfd, filename, mode, flags);
}

// ==========================================
// HOOK 3: OPENAT (MENCEGAT BUKA BUILD.PROP)
// ==========================================
asmlinkage long hooked_openat(int dfd, const char __user *filename, int flags, umode_t mode)
{
    char kfilename[256];
    if (copy_from_user(kfilename, filename, sizeof(kfilename)) == 0) {
        if (strstr(kfilename, "build.prop")) {
            load_fake_props();
            long ret = original_openat(dfd, filename, flags, mode);
            if (ret >= 0) {
                fake_fd = ret;
                read_offset = 0; // Reset posisi baca
            }
            return ret;
        }
    }
    return original_openat(dfd, filename, flags, mode);
}

// ==========================================
// HOOK 4: READ (SUNTIKKAN DATA PALSU)
// ==========================================
asmlinkage long hooked_read(unsigned int fd, char __user *buf, size_t count)
{
    if (fd == fake_fd && fake_build_prop != NULL) {
        size_t len = strlen(fake_build_prop);
        size_t available = len - read_offset;
        
        if (available <= 0) return 0; // EOF (End of File)
        
        if (count > available) count = available;
        
        if (copy_to_user(buf, fake_build_prop + read_offset, count)) return -EFAULT;
        
        read_offset += count;
        return count;
    }
    return original_read(fd, buf, count);
}

// ==========================================
// HOOK 5: CLOSE (RESET FD)
// ==========================================
asmlinkage long hooked_close(unsigned int fd)
{
    if (fd == fake_fd) {
        fake_fd = -1;
        read_offset = 0;
    }
    return original_close(fd);
}

// ==========================================
// TRIK SILUMAN: SEMBUNYIKAN MODUL INI
// ==========================================
static void hide_module(void) {
    // Hapus dari daftar /proc/modules
    list_del(&THIS_MODULE->list);
    // Hapus dari /sys/module
    kobject_del(&THIS_MODULE->mkobj.kobj);
}

static int __init kernel_spoofer_init(void)
{
    sys_call_table = (unsigned long **)kallsyms_lookup_name("sys_call_table");
    if (!sys_call_table) return -EINVAL;
    
    // Sembunyikan modul sebelum melakukan hook
    hide_module();
    
    disable_wp();
    // arm64: faccessat=48, openat=56, close=57, read=63, uname=160
    original_faccessat = (void *)sys_call_table[48];
    sys_call_table[48] = (unsigned long *)hooked_faccessat;
    
    original_openat = (void *)sys_call_table[56];
    sys_call_table[56] = (unsigned long *)hooked_openat;
    
    original_close = (void *)sys_call_table[57];
    sys_call_table[57] = (unsigned long *)hooked_close;
    
    original_read = (void *)sys_call_table[63];
    sys_call_table[63] = (unsigned long *)hooked_read;
    
    original_uname = (void *)sys_call_table[160];
    sys_call_table[160] = (unsigned long *)hooked_uname;
    enable_wp();
    
    // Hapus log dmesg agar tidak terlihat di Kernel Log
    printk(KERN_INFO "sys_mon: OK\n"); 
    return 0;
}

static void __exit kernel_spoofer_exit(void)
{
    disable_wp();
    if (sys_call_table) {
        if (original_faccessat) sys_call_table[48] = (unsigned long *)original_faccessat;
        if (original_openat) sys_call_table[56] = (unsigned long *)original_openat;
        if (original_close) sys_call_table[57] = (unsigned long *)original_close;
        if (original_read) sys_call_table[63] = (unsigned long *)original_read;
        if (original_uname) sys_call_table[160] = (unsigned long *)original_uname;
    }
    enable_wp();
    if (fake_build_prop) kfree(fake_build_prop);
}

module_init(kernel_spoofer_init);
module_exit(kernel_spoofer_exit);
MODULE_LICENSE("GPL");
