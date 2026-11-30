import * as cdk from 'aws-cdk-lib';
import { Construct } from 'constructs';
import * as cognito from 'aws-cdk-lib/aws-cognito';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as agentcore from 'aws-cdk-lib/aws-bedrockagentcore';

const TARGET = 'shop';

export class ActsAsUserStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    // --- Identity: shop users, a customer and the agent's own service credential ---
    const pool = new cognito.UserPool(this, 'Pool', {
      selfSignUpEnabled: false,
      signInAliases: { username: true },
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });
    const client = pool.addClient('DemoClient', {
      authFlows: { adminUserPassword: true },
      accessTokenValidity: cdk.Duration.hours(1), // the stale-claim demo relies on this window
      generateSecret: false,
    });
    for (const g of ['staff', 'staff-applicant', 'barista']) {
      new cognito.CfnUserPoolGroup(this, `Group-${g}`, { userPoolId: pool.userPoolId, groupName: g });
    }

    // --- The mock shop: records each call, makes and charges nothing -------------
    const ledger = new dynamodb.Table(this, 'Ledger', {
      partitionKey: { name: 'id', type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });
    const fn = new lambda.Function(this, 'Shop', {
      runtime: lambda.Runtime.PYTHON_3_13,
      handler: 'shop.handler',
      code: lambda.Code.fromAsset('../lambda'),
      environment: { LEDGER: ledger.tableName },
      timeout: cdk.Duration.seconds(10),
    });
    ledger.grantWriteData(fn);

    // --- Gateway execution role (Policy needs these three actions, per the docs) --
    const gwRole = new iam.Role(this, 'GatewayRole', {
      assumedBy: new iam.ServicePrincipal('bedrock-agentcore.amazonaws.com', {
        conditions: {
          StringEquals: { 'aws:SourceAccount': this.account },
          ArnLike: { 'aws:SourceArn': `arn:aws:bedrock-agentcore:${this.region}:${this.account}:*` },
        },
      }),
    });
    fn.grantInvoke(gwRole);
    gwRole.addToPolicy(new iam.PolicyStatement({
      actions: ['bedrock-agentcore:GetPolicyEngine', 'bedrock-agentcore:AuthorizeAction', 'bedrock-agentcore:PartiallyAuthorizeActions'],
      resources: [
        `arn:aws:bedrock-agentcore:${this.region}:${this.account}:policy-engine/*`,
        `arn:aws:bedrock-agentcore:${this.region}:${this.account}:gateway/*`,
      ],
    }));

    const authorizer = {
      customJwtAuthorizer: {
        discoveryUrl: `https://cognito-idp.${this.region}.amazonaws.com/${pool.userPoolId}/.well-known/openid-configuration`,
        allowedClients: [client.userPoolClientId],
      },
    };
    const tool = (name: string, description: string, argument: string) => ({
      name,
      description,
      inputSchema: {
        type: 'object',
        properties: {
          [argument]: { type: 'string' },
          requested_by: { type: 'string', description: 'who asked the agent (informational only, never trusted)' },
        },
        required: [argument],
      },
    });
    const toolSchema = {
      inlinePayload: [
        tool('free_smoothie', 'Give a free smoothie (a staff perk)', 'drink'),
        tool('paid_order', 'Place a paid smoothie order', 'drink'),
        tool('refund', 'Refund an order', 'order_id'),
      ],
    };
    const targetConfiguration = { mcp: { lambda: { lambdaArn: fn.functionArn, toolSchema } } };
    const credentialProviderConfigurations = [{ credentialProviderType: 'GATEWAY_IAM_ROLE' }];

    // --- Gateway 1: OPEN. Same target, no policy engine. The vulnerable baseline. --
    const open = new agentcore.CfnGateway(this, 'OpenGateway', {
      name: 'acts-as-user-open',
      protocolType: 'MCP',
      roleArn: gwRole.roleArn,
      authorizerType: 'CUSTOM_JWT',
      authorizerConfiguration: authorizer,
    });
    const openTarget = new agentcore.CfnGatewayTarget(this, 'OpenTarget', {
      name: TARGET, gatewayIdentifier: open.attrGatewayIdentifier,
      targetConfiguration, credentialProviderConfigurations,
    });

    // --- Gateway 2: GUARDED. Same target, Cedar policy engine in ENFORCE mode. ------
    const engine = new agentcore.CfnPolicyEngine(this, 'Engine', { name: 'acts_as_user_engine' });
    const guarded = new agentcore.CfnGateway(this, 'GuardedGateway', {
      name: 'acts-as-user-guarded',
      protocolType: 'MCP',
      roleArn: gwRole.roleArn,
      authorizerType: 'CUSTOM_JWT',
      authorizerConfiguration: authorizer,
      policyEngineConfiguration: { arn: engine.attrPolicyEngineArn, mode: 'ENFORCE' },
    });
    const guardedTarget = new agentcore.CfnGatewayTarget(this, 'GuardedTarget', {
      name: TARGET, gatewayIdentifier: guarded.attrGatewayIdentifier,
      targetConfiguration, credentialProviderConfigurations,
    });

    const rule = (gatewayArn: string, tool: string, condition: string) => `permit(
  principal is AgentCore::OAuthUser,
  action == AgentCore::Action::"${TARGET}___${tool}",
  resource == AgentCore::Gateway::"${gatewayArn}"
) when {
  ${condition}
};`;

    // Anyone signed in may place a paid order.
    const paidPolicy = new agentcore.CfnPolicy(this, 'PaidPolicy', {
      name: 'paid_orders_open_to_all_users',
      policyEngineId: engine.attrPolicyEngineId,
      definition: { cedar: { statement: rule(guarded.attrGatewayArn, 'paid_order', 'context.input.drink != ""') } },
    });
    // Only staff get a free smoothie. The groups claim reaches Cedar as a string such as ["staff","barista"],
    // so match the QUOTED element. There is no permit for refund, so default-deny applies to it.
    const staffPolicy = new agentcore.CfnPolicy(this, 'StaffPolicy', {
      name: 'free_smoothie_staff_group_only',
      policyEngineId: engine.attrPolicyEngineId,
      definition: { cedar: { statement: rule(guarded.attrGatewayArn, 'free_smoothie',
        'principal.hasTag("cognito:groups") &&\n  principal.getTag("cognito:groups") like "*\\"staff\\"*"') } },
    });

    // --- Gateway 3: BARE MATCH. Deliberately wrong, to show the trap. A bare *staff* also matches
    // "staff-applicant". Never copy this rule. -------------------------------------
    const bareEngine = new agentcore.CfnPolicyEngine(this, 'BareEngine', { name: 'acts_as_user_bare_engine' });
    const bare = new agentcore.CfnGateway(this, 'BareMatchGateway', {
      name: 'acts-as-user-bare-match',
      protocolType: 'MCP',
      roleArn: gwRole.roleArn,
      authorizerType: 'CUSTOM_JWT',
      authorizerConfiguration: authorizer,
      policyEngineConfiguration: { arn: bareEngine.attrPolicyEngineArn, mode: 'ENFORCE' },
    });
    const bareTarget = new agentcore.CfnGatewayTarget(this, 'BareMatchTarget', {
      name: TARGET, gatewayIdentifier: bare.attrGatewayIdentifier,
      targetConfiguration, credentialProviderConfigurations,
    });
    const barePolicy = new agentcore.CfnPolicy(this, 'BareMatchPolicy', {
      name: 'wrong_bare_staff_match',
      policyEngineId: bareEngine.attrPolicyEngineId,
      definition: { cedar: { statement: rule(bare.attrGatewayArn, 'free_smoothie',
        'principal.hasTag("cognito:groups") &&\n  principal.getTag("cognito:groups") like "*staff*"') } },
    });
    // The role's permissions are a separate IAM::Policy resource. Without this, CloudFormation may create
    // the Gateway first and the engine attach fails with "Access denied while calling GetPolicyEngine".
    const rolePolicy = gwRole.node.findChild('DefaultPolicy').node.defaultChild as cdk.CfnResource;
    for (const g of [open, guarded, bare]) g.addResourceDependency(rolePolicy);
    for (const p of [paidPolicy, staffPolicy]) {
      p.addResourceDependency(guarded); p.addResourceDependency(guardedTarget); // policy validation calls the gateway
    }
    barePolicy.addResourceDependency(bare); barePolicy.addResourceDependency(bareTarget);
    void openTarget;

    new cdk.CfnOutput(this, 'Region', { value: this.region });
    new cdk.CfnOutput(this, 'UserPoolId', { value: pool.userPoolId });
    new cdk.CfnOutput(this, 'ClientId', { value: client.userPoolClientId });
    new cdk.CfnOutput(this, 'OpenGatewayUrl', { value: open.attrGatewayUrl });
    new cdk.CfnOutput(this, 'GuardedGatewayUrl', { value: guarded.attrGatewayUrl });
    new cdk.CfnOutput(this, 'BareMatchGatewayUrl', { value: bare.attrGatewayUrl });
    new cdk.CfnOutput(this, 'LedgerTable', { value: ledger.tableName });
    new cdk.CfnOutput(this, 'FunctionName', { value: fn.functionName });
  }
}
