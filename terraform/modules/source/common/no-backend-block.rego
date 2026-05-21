package modules.source.common.no_backend_block

deny[msg] {
  terraform_block := input.terraform[_]
  terraform_block.backend

  msg := "Reusable Terraform modules must not define backend blocks. Terraform state backend belongs in live/root repositories."
}