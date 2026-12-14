#pragma once

#include <stddef.h>

// Copies `size` bytes from a host (non-enclave) address into enclave memory.
// Fails if the source range is null, overflows, or overlaps the enclave.
bool CopyFromHost(void* enclaveDst, const void* hostSrc, size_t size);

// Copies `size` bytes from enclave memory out to a host address, with the
// same validation on the destination range.
bool CopyToHost(void* hostDst, const void* enclaveSrc, size_t size);
