# GuardDuty — EKS threat detection
# Detects: compromised nodes, API server anomalies, crypto mining, C2 communication
resource "aws_guardduty_detector" "main" {
  enable = true

  datasources {
    # EKS audit log monitoring — detects:
    # - Anonymous API calls, privilege escalation, exposed dashboards
    kubernetes {
      audit_logs { enable = true }
    }

    # EKS runtime monitoring — detects:
    # - Suspicious processes, privilege escalation, crypto mining in containers
    runtime_monitoring {
      enable_kubernetes_eks_addon_management = true
    }

    # S3 data event monitoring
    s3_logs { enable = true }

    # Malware scan on EBS volumes
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes { enable = true }
      }
    }
  }

  tags = var.tags
}

# SNS topic for GuardDuty findings → Slack/PagerDuty
resource "aws_sns_topic" "guardduty_findings" {
  name              = "${var.cluster_name}-guardduty-findings"
  kms_master_key_id = var.kms_key_id
  tags              = var.tags
}

# EventBridge rule — HIGH/CRITICAL findings page on-call immediately
resource "aws_cloudwatch_event_rule" "guardduty_high" {
  name        = "${var.cluster_name}-guardduty-high-severity"
  description = "GuardDuty HIGH/CRITICAL findings"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", 7] }]   # HIGH = 7+, CRITICAL = 9+
    }
  })
  tags = var.tags
}

resource "aws_cloudwatch_event_target" "guardduty_sns" {
  rule = aws_cloudwatch_event_rule.guardduty_high.name
  arn  = aws_sns_topic.guardduty_findings.arn
}

variable "cluster_name" { type = string }
variable "kms_key_id"   { type = string }
variable "tags"         { type = map(string); default = {} }

output "guardduty_detector_id" { value = aws_guardduty_detector.main.id }
output "findings_sns_arn"      { value = aws_sns_topic.guardduty_findings.arn }
