# Sharus Antivirus - Root Makefile
CC = gcc
CFLAGS = -Wall -Wextra -O2 -Iinclude
TARGET = sharus.exe
SRCS = src/database.c src/scanner.c src/hasher.c src/main.c

all: $(TARGET)

$(TARGET): $(SRCS) include/sharus.h include/hasher.h
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS)

clean:
	del /f $(TARGET)
