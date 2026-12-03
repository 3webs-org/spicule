/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include "contract-fixture.h"

int contract_repeated_in_definition(void *object grant(contract_ready))
{
	return contract_primitive(object);
}

/* The same static name in the other translation unit is a separate function. */
withtok(null_terminated)
static const char *contract_local_identity(void)
{
	return 0;
}
