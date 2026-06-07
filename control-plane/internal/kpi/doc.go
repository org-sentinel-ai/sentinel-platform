// Package kpi implements the four strategy-level KPI queries defined in
// STRATEGY.md §9. All metrics are computed directly in SQL so that the
// dashboard and external consumers see the same numbers with zero caching
// complexity.
//
// The four KPIs are:
//   1. % Safe-Pin PRs merged within 7 days
//   2. % runtime kills where the package was also flagged pre-install
//   3. # packages flagged before OSV files a CVE (pre-CVE count)
//   4. Average days from agent install to first true-positive kill
package kpi
