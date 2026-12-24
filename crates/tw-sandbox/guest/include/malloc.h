/* QuickJS includes this under __wasi__ and wasm32-unknown-unknown has none. */
#include <stddef.h>
size_t malloc_usable_size(void *ptr);
