#include <stdio.h>
#include <string.h>

int eina_init(void);
int eina_shutdown(void);
const char *eina_stringshare_add(const char *text);
void eina_stringshare_del(const char *text);

int main(int argc, char **argv)
{
    if (argc != 2)
        return 5;
    const char *input = argv[1];
    if (eina_init() != 1)
        return 1;
    const char *one = eina_stringshare_add(input);
    const char *two = eina_stringshare_add(input);
    if (!one || one != two || strcmp(one, input))
        return 2;
    eina_stringshare_del(two);
    if (strcmp(one, input))
        return 3;
    eina_stringshare_del(one);
    if (eina_shutdown() != 0)
        return 4;
    puts("EINA_PHASE1_ORACLE_PASS");
    return 0;
}
