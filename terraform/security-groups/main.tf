# EKS Security Groups — minimal required access, explicit deny via absence
resource "aws_security_group" "cluster" {
  name        = "${var.cluster_name}-cluster-sg"
  description = "EKS cluster control plane — minimal access"
  vpc_id      = var.vpc_id
  tags        = merge(var.tags, { Name = "${var.cluster_name}-cluster-sg" })
}

# Nodes → control plane: required for kubelet/kube-proxy
resource "aws_security_group_rule" "cluster_from_nodes" {
  type                     = "ingress"
  from_port                = 443
  to_port                  = 443
  protocol                 = "tcp"
  source_security_group_id = aws_security_group.nodes.id
  security_group_id        = aws_security_group.cluster.id
  description              = "Nodes to control plane HTTPS"
}

resource "aws_security_group" "nodes" {
  name        = "${var.cluster_name}-node-sg"
  description = "EKS worker nodes"
  vpc_id      = var.vpc_id
  tags = merge(var.tags, {
    Name                                        = "${var.cluster_name}-node-sg"
    "kubernetes.io/cluster/${var.cluster_name}" = "owned"
    "karpenter.sh/discovery"                    = var.cluster_name
  })
}

# Nodes → nodes: pod-to-pod communication
resource "aws_security_group_rule" "nodes_internal" {
  type              = "ingress"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  self              = true
  security_group_id = aws_security_group.nodes.id
  description       = "Node-to-node all traffic"
}

# ALB → nodes: HTTP traffic on node ports
resource "aws_security_group_rule" "nodes_from_alb" {
  type                     = "ingress"
  from_port                = 8080
  to_port                  = 8080
  protocol                 = "tcp"
  source_security_group_id = var.alb_security_group_id
  security_group_id        = aws_security_group.nodes.id
  description              = "ALB to node HTTP"
}

resource "aws_security_group_rule" "nodes_egress" {
  type              = "egress"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.nodes.id
  description       = "All outbound (filtered by network policies)"
}

variable "cluster_name"          { type = string }
variable "vpc_id"                { type = string }
variable "alb_security_group_id" { type = string }
variable "tags"                  { type = map(string); default = {} }

output "cluster_sg_id" { value = aws_security_group.cluster.id }
output "node_sg_id"    { value = aws_security_group.nodes.id }
