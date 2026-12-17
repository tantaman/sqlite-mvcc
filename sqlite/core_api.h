#pragma once

#include <stdint.h>

/* Opaque forward/placeholder typedefs for Bedrock-compiled union handles/fields */
typedef struct AggBox AggBox;
typedef struct { void *_opaque; } OptTableChunk;
typedef struct { void *_opaque; } OptIndexChunk;
typedef struct { void *_opaque; } OptNode;
typedef struct { void *_opaque; } KOptNode;
typedef struct { void *_opaque; } OptDbRoot;
typedef struct { void *_opaque; } OptCowPager;
typedef struct { uint64_t _opaque[2]; } BvNode;
#include "sqlite_core.h"
