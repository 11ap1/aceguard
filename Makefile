TARGET := iphone:clang:latest:15.0
ARCHS := arm64
DEBUG := 0

TWEAK_NAME := aceguard
aceguard_FILES := aceguard.mm arm64hook.c rebind.c
aceguard_CFLAGS := -O2 -Wall -fno-rtti -fno-exceptions
