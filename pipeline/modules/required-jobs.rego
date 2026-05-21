package pipeline.required_jobs

deny[msg] {
  input["publish-module"]
  msg := "Local publish-module job definition is not allowed. Module publishing must come only from shared module pipeline."
}

deny[msg] {
  input["module-source-policy-check"]
  msg := "Local module-source-policy-check override is not allowed. Module source governance must come only from shared module pipeline."
}

deny[msg] {
  input["module-plan-policy-check"]
  msg := "Local module-plan-policy-check override is not allowed. Module plan governance must come only from shared module pipeline."
}