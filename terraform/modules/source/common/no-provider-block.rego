package modules.source.common.no_provider_block

deny[msg] {
  input.provider

  msg := "Reusable Terraform modules must not define provider blocks. Provider configuration belongs in live/root repositories."
}