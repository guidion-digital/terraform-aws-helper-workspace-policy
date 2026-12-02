Part of the [Terrappy framework](https://github.com/guidion-digital/terrappy).

---

Small helper module which generates least-privilage policies necessary for application modules to be able to create their resources.

# Rationale

The permissions needed by the Terrappy application modules in order to create their necessary resources are known. For this reason, we template them (by type) here, and use this helper module to create consistent IAM policies for use with application modules.

We do not create the IAM user here, since we also want to use this with the pretend [S3 Workspaces](https://github.com/GuidionOps/terraform-aws-infra-s3-workspaces/) module (which does not need an IAM user created for it).

# Usage

See the [examples folder](./examples), and bear in mind that it doubles as a test. Read the [README](./examples/test_app/README.md) in there for details on how that works.

In most cases, it is expected for the client code (the [S3 workspace](https://github.com/GuidionOps/terraform-aws-infra-s3-workspaces/) and [TFE workspace](https://github.com/guidion-digital/terraform-tfe-infra-workspaces) modules) to provide full resource ARNs to add permissions for. For example, when creating a policy for the [container application module](https://github.com/GuidionOps/terraform-module-aws-ecs-fargate-container), you specify:

```hcl
...

  container_app = {
    targetgroup_arn : string,
    loadbalancers : list(string),
    loadbalancer_listener_arn : string,
    ecs_cluster_arn : string,
    ecs_service_arn : string,
    ecs_event_capture_rule_arn : string,
    ecs_event_capture_log_group_arn : string,
    alb_loadbalancer_arn : optional(string),
    alb_targetgroup_arn : optional(string),
    alb_listener_arn : optional(string)
  }

...
```

in order to create permissions for a limited set of targetgroups, loadbalancers, etc.

The ARNs are worked out in the workspace modules ([S3 workspace](https://github.com/GuidionOps/terraform-aws-infra-s3-workspaces/) and [TFE workspace](https://github.com/guidion-digital/terraform-tfe-infra-workspaces) from which this module is called.

For an internal ALB, the TFE workspace module supplies the application-named
load balancer, target group, and listener ARNs. The optional ALB fields scope
target-group and listener permissions to those resources; existing NLB callers
can omit them.

The `container_app` policy also includes the Terraform permissions required to
manage ECS lifecycle event capture through EventBridge and CloudWatch Logs.
Those permissions are for the Terraform workspace principal; they are not
permissions for the ECS task role. EventBridge rule actions are scoped to the
forwarded `container_app.ecs_event_capture_rule_arn`, and the new log-group
tagging actions are scoped to the forwarded event log group ARN. These fields
are optional for backwards compatibility with older TFE workspace modules; the
event-capture statements are omitted when they are not supplied.
The account-level CloudWatch Logs resource-policy actions remain scoped to `*`
because those APIs do not support resource ARNs.

The `alb_app` policies are for [app-alb-lambda](https://github.com/guidion-digital/terraform-aws-app-alb-lambda): Lambdas behind an Application Load Balancer. The type is two policies (compute, and network) and doesn't build on the `lambda_app` or `api_app` ones, so that it stays within the role's managed policy limit and has no `ec2:*`, `acm:*` or `cloudformation:*` wildcards. It doesn't let the workspace create or change a VPC, subnets or routes: the network comes from the infrastructure repo. A workspace that does need to build one (such as the module's test workspace, whose example creates its own VPC) gets that from its own `workspace_policy`.
