/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include "../../include/ownership.h"

tokdef native_signal_mask l_unlimited;

struct signal_update { unsigned old_mask; };

int block_signals(struct signal_update *update grant(native_signal_mask));
void publish_update(struct signal_update *update withtok(native_signal_mask));
void restore_signals(struct signal_update *update consume(native_signal_mask));

void checked_update(void)
{
	struct signal_update update;
	if (block_signals(&update) != 0) return;
	publish_update(&update);
	restore_signals(&update);
}

void failed_mask_update(void)
{
	struct signal_update update;
	if (block_signals(&update) != 0)
		publish_update(&update); /* ownership-expect ownership-expect-reason: required ownership capability token is not held */
	else
		restore_signals(&update);
}

void premature_restore(void)
{
	struct signal_update update;
	if (block_signals(&update) != 0) return;
	restore_signals(&update);
	publish_update(&update); /* ownership-expect ownership-expect-reason: required ownership capability token is not held */
}
