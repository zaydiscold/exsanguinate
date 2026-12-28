// Additional Rule registrations from subflow.hh, double.hh, condexe.hh and constseq.hh.
// Included in makeRule by dflow_check.py, before the shared judge undefines ADD.
ADD(RuleSubvarZext) ADD(RuleSubvarSext) ADD(RuleSubvarSubpiece)
ADD(RuleSubvarShift) ADD(RuleSubvarCompZero) ADD(RuleSubvarAnd)
ADD(RuleSplitFlow) ADD(RuleSubfloatConvert) ADD(RuleDumptyHumpLate)
ADD(RuleDoubleIn) ADD(RuleDoubleOut) ADD(RuleDoubleLoad) ADD(RuleDoubleStore)
ADD(RuleOrPredicate) ADD(RuleSplitCopy) ADD(RuleSplitLoad) ADD(RuleSplitStore)
ADD(RuleStringCopy) ADD(RuleStringStore)
