/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef UROV_Z_BTF_H
#define UROV_Z_BTF_H

/* Overlay, loader and offline inspection must parse the same BTF records and
 * prototypes. Keeping two copies with the same guard made inclusion order
 * silently select an older parser when both subsystems shared a translation
 * unit. This header remains available in overlay-only builds as well. */
#include "kclf/kclf_btf.h"
#endif
