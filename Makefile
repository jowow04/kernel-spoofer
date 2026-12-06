obj-m += kernel_spoofer.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)
CROSS_COMPILE ?= aarch64-linux-gnu-

all:
[TEKAN TOMBOL TAB DI KEYBOARD] $(MAKE) -C $(KDIR) M=$(PWD) ARCH=arm64 CROSS_COMPILE=$(CROSS_COMPILE) modules

clean:
[TEKAN TOMBOL TAB DI KEYBOARD] $(MAKE) -C $(KDIR) M=$(PWD) clean
