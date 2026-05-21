package pipeline.required_includes

required_projects := {
  "infra_team/platform-pipelines",
}

required_files := {
  "terraform/modules/aws.yml",
}

deny[msg] {
  not input.include
  msg := "Missing include block. Required shared module pipeline template must be included."
}

deny[msg] {
  required_project := required_projects[_]
  not include_project_exists(required_project)
  msg := sprintf("Missing required shared pipeline project include: %s", [required_project])
}

deny[msg] {
  required_file := required_files[_]
  not include_file_exists(required_file)
  msg := sprintf("Missing required shared module pipeline file include: %s", [required_file])
}

include_project_exists(project) {
  include := input.include[_]
  include.project == project
}

include_file_exists(file) {
  include := input.include[_]
  include.file == file
}

# This enforces
# include:
#
#  - project: infra_team/platform-pipelines
#    file: terraform/modules/aws.yml

# If removes shared templates from pipeline file, the MR pipeline fails.