CC   = gcc
CFLAGS = -Wall -Wextra -02
LDLIBS -lm


pwcheck: main.c pwcheck.c pwcheck.h
     $(CC) $(CFLAGS) main.c pwcheck.c pwcheck.h $(LDBLIS)


clean:
     del /Q pwcheck.exe errors.txt


.PHONY: clean	 
