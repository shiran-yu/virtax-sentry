#!/usr/bin/env bash
# Three parts one after another: templates, the budget of a tree, and the same with each fork armed by itself.
cd "$(dirname "$0")"; ./template.sh
CASE=fork-budget ./fork-budget.sh; a=$?
CASE=fork-budget-each-armed ARM_FORKS=yes ./fork-budget.sh; echo "exit codes: budget $a, each armed $?"
