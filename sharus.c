#include "sharus.h"

Database mkdatabase(int32 cap){
    Database db;
    Entry *p;
    int32 size;

    db.num=0;
    db.cap=cap;
    size= cap*sizeof(Entry);
    p= (Entry *)malloc(size);
    assert(p);
    memset(p,0,size);
    db.entries = p;

    return db;
}

Database addtodb(Database db, Entry e){
    int32 size,cap;

    if(db.num == db.cap){
        cap= db.cap + Blocksize;
        size = cap * sizeof(Entry);
        db.entries = realloc(db.entries,size);
        assert(db.entries);
        db.cap = cap;
    }

    db.entries[db.num] = e;
    db.num++;

    return db;
}

void destroydb(Database db){
    db.cap=0;
    db.num=0;
    free(db.entries);

    return;
}

void showdb(Database db){
    int32 n;
    printf("cap: \t%d\n num: \t%d\n", db.cap,db.num);

    for(n=0;n<db.num;n++){
        printf("%s\t%s\n",db.entries[n].file,db.entries[n].dir);
    }
    return;
}

bool adddir(Database *db, int8 *dir){
    
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    Database db;

    Entry e1 = {
        .file = "FILE1.txt",
        .dir  = "/tmp" 
    };

    Entry e2 = {
        .file = "anotherfile.txt",
        .dir  = "/tmp" 
    };

    /* 1. First create the database */
    db = mkdatabase(50000);

    /* 2. Then add items to it */
    db = addtodb(db, e1);
    db = addtodb(db, e2);

    /* 3. Print database contents */
    showdb(db);

    /* 4. Clean up memory */
    destroydb(db);

    return 0;
}
