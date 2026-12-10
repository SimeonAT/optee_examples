global-incdirs-y += include
incdirs_ext-y += ../common

srcs-y += context_switch.c
srcs-y += ../common/common.c

# To remove a certain compiler flag, add a line like this
#cflags-template_ta.c-y += -Wno-strict-prototypes