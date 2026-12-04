variable "alb_app" {
  description = <<-EOT
    Values used when creating IAM resources for an ALB application: Lambdas behind an
    Application Load Balancer, as deployed by app-alb-lambda. The ARN patterns are
    worked out by the caller from the names that module gives its resources.
  EOT

  type = object({
    sqs_arns                = list(string),
    event_arns              = list(string),
    loadbalancer_arns       = list(string),
    targetgroup_arns        = list(string),
    access_logs_bucket_arns = list(string),
    firewall_arns           = list(string)
  })

  default = null
}

# Unlike the other application types, this one doesn't build on the lambda or api
# policies. Those carry wildcards (ec2:*, cloudformation:*, acm:*) and permissions
# for services this type doesn't deploy. The workspace role also already has six
# common policies attached, and the default limit is ten, so this type is kept to
# two policies: compute (Lambda and its triggers) and network (security groups,
# ALB, certificate, access logs, WAF)

data "aws_iam_policy_document" "alb0" {
  count = var.alb_app != null ? 1 : 0

  statement {
    sid    = "lambda0"
    effect = "Allow"
    # Also covers the aliases (function:<name>:<alias>)
    resources = ["arn:aws:lambda:*:${data.aws_caller_identity.current.account_id}:function:${var.application_name}-*"]
    actions = [
      "lambda:AddPermission",
      "lambda:CreateAlias",
      "lambda:CreateFunction",
      "lambda:DeleteAlias",
      "lambda:DeleteFunction",
      "lambda:DeleteFunctionConcurrency",
      "lambda:GetAlias",
      "lambda:GetFunction",
      "lambda:GetFunctionCodeSigningConfig",
      "lambda:GetFunctionConfiguration",
      "lambda:GetPolicy",
      "lambda:ListAliases",
      "lambda:ListTags",
      "lambda:ListVersionsByFunction",
      "lambda:PublishVersion",
      "lambda:PutFunctionConcurrency",
      "lambda:RemovePermission",
      "lambda:TagResource",
      "lambda:UntagResource",
      "lambda:UpdateAlias",
      "lambda:UpdateFunctionCode",
      "lambda:UpdateFunctionConfiguration"
    ]
  }

  # Event source mappings have generated IDs, so they can't be scoped by name
  statement {
    sid       = "lambda1"
    effect    = "Allow"
    resources = ["*"]
    actions = [
      "lambda:CreateEventSourceMapping",
      "lambda:DeleteEventSourceMapping",
      "lambda:GetEventSourceMapping",
      "lambda:ListEventSourceMappings",
      "lambda:UpdateEventSourceMapping"
    ]
  }

  # Creating an event source mapping with tags also needs permission to tag it
  statement {
    sid       = "lambda2"
    effect    = "Allow"
    resources = ["arn:aws:lambda:*:${data.aws_caller_identity.current.account_id}:event-source-mapping:*"]
    actions = [
      "lambda:ListTags",
      "lambda:TagResource",
      "lambda:UntagResource"
    ]
  }

  statement {
    sid       = "events0"
    effect    = "Allow"
    resources = var.alb_app.event_arns
    actions = [
      "events:DeleteRule",
      "events:DescribeRule",
      "events:ListTagsForResource",
      "events:ListTargetsByRule",
      "events:PutRule",
      "events:PutTargets",
      "events:RemoveTargets",
      "events:TagResource",
      "events:UntagResource"
    ]
  }

  # The queues normally come from the infrastructure repo, but the module's example
  # creates one. Same scope as the other application types
  statement {
    sid       = "sqs0"
    effect    = "Allow"
    resources = var.alb_app.sqs_arns
    actions   = ["sqs:*"]
  }

  statement {
    sid       = "logs0"
    effect    = "Allow"
    resources = ["arn:aws:logs:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${var.application_name}-*"]
    actions = [
      "logs:CreateLogGroup",
      "logs:DeleteLogGroup",
      "logs:DeleteSubscriptionFilter",
      "logs:DescribeSubscriptionFilters",
      "logs:ListTagsForResource",
      "logs:ListTagsLogGroup",
      "logs:PutRetentionPolicy",
      "logs:PutSubscriptionFilter",
      "logs:TagResource",
      "logs:UntagResource"
    ]
  }

  statement {
    sid       = "logs1"
    effect    = "Allow"
    resources = ["*"]
    actions   = ["logs:DescribeLogGroups"]
  }
}

data "aws_iam_policy_document" "alb1" {
  count = var.alb_app != null ? 1 : 0

  # Reads made by the provider for the existing VPC and subnets, the security groups
  # and VPC Lambdas. ELB calls GetSecurityGroupsForVpc when creating the load balancer
  statement {
    sid       = "ec2read0"
    effect    = "Allow"
    resources = ["*"]
    actions = [
      "ec2:Describe*",
      "ec2:GetSecurityGroupsForVpc"
    ]
  }

  # The security groups of the ALB and of VPC Lambdas. The VPC and subnets come from
  # the infrastructure repo, so the workspace can't create or change those. Security
  # groups have generated IDs, so they can't be scoped by name. The network interface
  # actions are for destroys: the provider removes the ENIs VPC Lambdas leave behind
  # before it can delete their security groups
  statement {
    sid       = "ec2write0"
    effect    = "Allow"
    resources = ["*"]
    actions = [
      "ec2:AuthorizeSecurityGroupEgress",
      "ec2:AuthorizeSecurityGroupIngress",
      "ec2:CreateSecurityGroup",
      "ec2:CreateTags",
      "ec2:DeleteNetworkInterface",
      "ec2:DeleteSecurityGroup",
      "ec2:DeleteTags",
      "ec2:DetachNetworkInterface",
      "ec2:ModifySecurityGroupRules",
      "ec2:RevokeSecurityGroupEgress",
      "ec2:RevokeSecurityGroupIngress",
      "ec2:UpdateSecurityGroupRuleDescriptionsEgress",
      "ec2:UpdateSecurityGroupRuleDescriptionsIngress"
    ]
  }

  statement {
    sid       = "elbread0"
    effect    = "Allow"
    resources = ["*"]
    actions = [
      "elasticloadbalancing:DescribeCapacityReservation",
      "elasticloadbalancing:DescribeListenerAttributes",
      "elasticloadbalancing:DescribeListenerCertificates",
      "elasticloadbalancing:DescribeListeners",
      "elasticloadbalancing:DescribeLoadBalancerAttributes",
      "elasticloadbalancing:DescribeLoadBalancers",
      "elasticloadbalancing:DescribeRules",
      "elasticloadbalancing:DescribeTags",
      "elasticloadbalancing:DescribeTargetGroupAttributes",
      "elasticloadbalancing:DescribeTargetGroups",
      "elasticloadbalancing:DescribeTargetHealth"
    ]
  }

  # The load balancer, its listeners and listener rules, and its target groups
  statement {
    sid       = "elbwrite0"
    effect    = "Allow"
    resources = concat(var.alb_app.loadbalancer_arns, var.alb_app.targetgroup_arns)
    actions = [
      "elasticloadbalancing:AddListenerCertificates",
      "elasticloadbalancing:AddTags",
      "elasticloadbalancing:CreateListener",
      "elasticloadbalancing:CreateLoadBalancer",
      "elasticloadbalancing:CreateRule",
      "elasticloadbalancing:CreateTargetGroup",
      "elasticloadbalancing:DeleteListener",
      "elasticloadbalancing:DeleteLoadBalancer",
      "elasticloadbalancing:DeleteRule",
      "elasticloadbalancing:DeleteTargetGroup",
      "elasticloadbalancing:DeregisterTargets",
      "elasticloadbalancing:ModifyCapacityReservation",
      "elasticloadbalancing:ModifyListener",
      "elasticloadbalancing:ModifyListenerAttributes",
      "elasticloadbalancing:ModifyLoadBalancerAttributes",
      "elasticloadbalancing:ModifyRule",
      "elasticloadbalancing:ModifyTargetGroup",
      "elasticloadbalancing:ModifyTargetGroupAttributes",
      "elasticloadbalancing:RegisterTargets",
      "elasticloadbalancing:RemoveListenerCertificates",
      "elasticloadbalancing:RemoveTags",
      "elasticloadbalancing:SetIpAddressType",
      "elasticloadbalancing:SetRulePriorities",
      "elasticloadbalancing:SetSecurityGroups",
      "elasticloadbalancing:SetSubnets",
      "elasticloadbalancing:SetWebAcl"
    ]
  }

  # Only needed the first time a load balancer is created in the account
  statement {
    sid       = "elbservicerole0"
    effect    = "Allow"
    resources = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/aws-service-role/elasticloadbalancing.amazonaws.com/AWSServiceRoleForElasticLoadBalancing"]
    actions   = ["iam:CreateServiceLinkedRole"]

    condition {
      test     = "StringEquals"
      variable = "iam:AWSServiceName"
      values   = ["elasticloadbalancing.amazonaws.com"]
    }
  }

  # The listener's certificate. Certificates have generated IDs, and requesting one
  # can't be scoped to a resource
  statement {
    sid       = "acm0"
    effect    = "Allow"
    resources = ["*"]
    actions = [
      "acm:AddTagsToCertificate",
      "acm:RequestCertificate"
    ]
  }

  statement {
    sid       = "acm1"
    effect    = "Allow"
    resources = ["arn:aws:acm:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:certificate/*"]
    actions = [
      "acm:DeleteCertificate",
      "acm:DescribeCertificate",
      "acm:ListTagsForCertificate",
      "acm:RemoveTagsFromCertificate"
    ]
  }

  # The validation and alias records are created in the DNS account
  statement {
    sid       = "sts0"
    effect    = "Allow"
    resources = [var.domain_account_role]
    actions   = ["sts:AssumeRole"]
  }

  statement {
    sid       = "s30"
    effect    = "Allow"
    resources = var.alb_app.access_logs_bucket_arns
    actions   = ["s3:*"]
  }

  # Optional regional WAF on the ALB
  statement {
    sid       = "waf0"
    effect    = "Allow"
    resources = var.alb_app.firewall_arns
    actions = [
      "wafv2:AssociateWebACL",
      "wafv2:CreateIPSet",
      "wafv2:CreateWebACL",
      "wafv2:DeleteIPSet",
      "wafv2:DeleteWebACL",
      "wafv2:DisassociateWebACL",
      "wafv2:GetIPSet",
      "wafv2:GetWebACL",
      "wafv2:ListTagsForResource",
      "wafv2:TagResource",
      "wafv2:UntagResource",
      "wafv2:UpdateIPSet",
      "wafv2:UpdateWebACL"
    ]
  }

  statement {
    sid       = "waf1"
    effect    = "Allow"
    resources = ["*"]
    actions = [
      "wafv2:GetWebACLForResource",
      "wafv2:ListIPSets",
      "wafv2:ListWebACLs"
    ]
  }
}

resource "aws_iam_policy" "alb_app_policies" {
  for_each = var.alb_app != null ? {
    "alb-app0" = data.aws_iam_policy_document.alb0,
    "alb-app1" = data.aws_iam_policy_document.alb1
  } : {}

  name   = "${var.application_name}-${each.key}"
  path   = "/tfe/"
  policy = one(each.value).json
}

output "alb_type_policy_arns" {
  description = "Will have a value if the application type was 'alb_app'"
  value       = [for this_policy in aws_iam_policy.alb_app_policies : this_policy.arn]
}

output "generated_alb_policy_1" {
  description = "Second (network) policy string that was generated. Used for testing"
  value       = one([for this_app in data.aws_iam_policy_document.alb1 : this_app.json])
}
