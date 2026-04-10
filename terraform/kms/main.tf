# KMS keys for EKS secrets encryption and ECR image encryption
resource "aws_kms_key" "eks_secrets" {
  description             = "EKS cluster ${var.cluster_name} secrets encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  multi_region            = false

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableRootAccess"
        Effect = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "AllowEKS"
        Effect = "Allow"
        Principal = { Service = "eks.amazonaws.com" }
        Action   = ["kms:DescribeKey", "kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"]
        Resource = "*"
      }
    ]
  })
  tags = merge(var.tags, { Name = "${var.cluster_name}-eks-secrets-kms" })
}

resource "aws_kms_alias" "eks_secrets" {
  name          = "alias/${var.cluster_name}/eks-secrets"
  target_key_id = aws_kms_key.eks_secrets.key_id
}

resource "aws_kms_key" "ecr" {
  description             = "ECR repository encryption for ${var.cluster_name}"
  deletion_window_in_days = 7
  enable_key_rotation     = true
  tags = merge(var.tags, { Name = "${var.cluster_name}-ecr-kms" })
}

data "aws_caller_identity" "current" {}
variable "cluster_name" { type = string }
variable "tags"         { type = map(string); default = {} }

output "eks_secrets_kms_arn" { value = aws_kms_key.eks_secrets.arn }
output "ecr_kms_arn"         { value = aws_kms_key.ecr.arn }
