# Sharus Antivirus - Root Makefile
CC = gcc
CFLAGS = -Wall -Wextra -O2 -Iinclude
TARGET = sharus.exe
SRCS = src/database.c src/scanner.c src/hasher.c src/threats.c src/entropy.c src/main.c

all: $(TARGET)

$(TARGET): $(SRCS) include/sharus.h include/hasher.h include/threats.h include/entropy.h
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) -lm

clean:
	del /f $(TARGET)
