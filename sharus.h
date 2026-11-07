#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdbool.h>
#include <assert.h>
#include <errno.h>
#include <dirent.h>

#define Blocksize 50000

/* Fixed-width integer types used by Dr. Birch */
typedef unsigned char      int8;
typedef unsigned short int int16;
typedef unsigned int       int32;
typedef unsigned long long int64;

#define Blocksize 50000

/* Shorthand casting macros */
#define $8 (int8 *)
#define $6 (int16)
#define $2 (int32)
#define $4 (int64)
#define $c (char *)
#define $i (int)

typedef int8 Dir[64];
typedef int8 File[32];

struct s_entry {
  Dir dir;
  File file;
};

typedef struct s_entry Entry;

struct s_database{
  Entry *entries;   //array of entries
  int32 cap;        //capacity of the database            
  int32 num;        //number of entries in the database
};

typedef struct s_database Database;

Database mkdatabase(int32);
bool adddir(Database*,int8*);
Database addtodb(Database,Entry);
void destroydb(Database);
void showdb(Database);

int main(int, char**);

