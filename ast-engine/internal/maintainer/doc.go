// Package maintainer queries registry metadata (npm / pypi) and flags
// anomalies such as maintainer churn and sudden releases after long
// dormancy.  It is intended for use by the AST engine's scan pipeline.
package maintainer
