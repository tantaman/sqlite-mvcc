/*
 * Finding callers without unwind tables, which the compiled engine does not
 * have: walk up the stack and keep the words that point into this executable
 * just after a call instruction. A stale word can slip through, so callers are
 * a hint, not proof.
 */

#ifndef PF_STACK_H
#define PF_STACK_H

/* Up to `cap` return addresses found above `sp`, nearest first. */
int pf_callers(const void *sp, void **out, int cap);
bool pf_in_text(const void *pc);
void pf_stack_init_thread(void);

#endif
