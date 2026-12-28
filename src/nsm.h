#pragma once

// NOTE:
// This header existed in older NetSkyMonitor versions and defined scan_event_t.
// The canonical definitions now live in include/common.h.
// Keeping this file as a thin wrapper avoids ABI/struct-size mismatches when
// incremental builds or third-party modules still include "nsm.h".

#include "common.h"
