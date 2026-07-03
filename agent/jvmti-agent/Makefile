# Makefile for libjvmti_symbols.so
#
# Requires JAVA_HOME to point to a JDK with jvmti.h.
# Example:
#   make JAVA_HOME=/usr/lib/jvm/java-17-openjdk

CC      := gcc
CFLAGS  := -shared -fPIC -Wall -Wextra -O2
INCLUDES := -I$(JAVA_HOME)/include -I$(JAVA_HOME)/include/linux

.PHONY: all clean

all: libjvmti_symbols.so

libjvmti_symbols.so: sentinel_jvmti.c
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $<

clean:
	rm -f libjvmti_symbols.so
