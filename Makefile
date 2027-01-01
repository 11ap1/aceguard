TARGET := iphone:clang:16.5:15.0
ARCHS := arm64
DEBUG := 0

ifeq ($(THEOS),)
THEOS := $(HOME)/theos
endif

include $(THEOS)/makefiles/common.mk

TWEAK_NAME := aceguard
aceguard_FILES := aceguard.mm arm64hook.c rebind.c
aceguard_CFLAGS := -O2 -Wall -fno-rtti -fno-exceptions

include $(THEOS_MAKE_PATH)/tweak.mk
