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

void destroydb(Database db){
    db.cap=0;
    db.num=0;
    free(db.entries);

    return;
}


void showdb(Database db){
    printf("cap: \t%d\n num: \t%d\n", db.cap,db.num);
    return;
}

int main(int argc, char **argv) {
    Database db;

    db=mkdatabase(50000);
    showdb(db);
    destroydb(db);
    return 0;
}

