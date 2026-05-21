package pipeline.required_jobs

deny[msg] {
  input.apply
  msg := "Local apply job definition is not allowed. Apply must come only from shared live Terraform pipeline."
}

deny[msg] {
  input.destroy
  msg := "Local destroy job definition is not allowed. Destroy must come only from shared live Terraform pipeline."
}

deny[msg] {
  input["terraform-policy-check"]
  msg := "Local terraform-policy-check override is not allowed. Policy enforcement must come only from shared platform pipeline."
}

deny[msg] {
  input["conftest-source-check"]
  msg := "Local conftest-source-check override is not allowed. Source governance must come only from shared platform pipeline."
}