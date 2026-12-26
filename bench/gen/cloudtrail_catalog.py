"""CloudTrail event names per AWS service, with weights, and the service mix of each kind of caller.

`CATALOG[key] = (event source, names)`. A name may carry a weight (`GetObject:40`). Names
without one form the long tail: each gets a little less than the one before it. The lists
are real API names, so that field values, token shapes and cardinalities look like a real
trail. Names that only an attack scenario may produce (StopLogging, DeleteTrail,
CreateUser, AttachUserPolicy, PutBucketAcl and the like) are left out on purpose, so the
answer key stays unambiguous.
"""

from __future__ import annotations

from typing import Dict, List, Tuple

CATALOG = {
    "ec2": (
        "ec2.amazonaws.com",
        """
        DescribeInstances:30 DescribeNetworkInterfaces:14 DescribeSecurityGroups:10 DescribeSubnets:9
        DescribeVpcs:8 DescribeVolumes:7 DescribeTags:6 DescribeInstanceStatus:6 DescribeImages:5
        DescribeAvailabilityZones:4 DescribeRouteTables:3 DescribeRegions:3 DescribeAddresses:2
        DescribeSnapshots:2 DescribeLaunchTemplates:2 DescribeLaunchTemplateVersions:2
        DescribeInstanceTypes:2 CreateNetworkInterface:2 DeleteNetworkInterface:2 CreateTags:2
        AssignPrivateIpAddresses:1 UnassignPrivateIpAddresses:0.8 RunInstances:0.8 TerminateInstances:0.7
        DescribeKeyPairs DescribeNatGateways DescribeInternetGateways DescribeVpcEndpoints DescribeFlowLogs
        DescribeNetworkAcls DescribeSecurityGroupRules DescribeInstanceAttribute DescribeVolumeStatus
        DescribeAccountAttributes AttachNetworkInterface DescribeTransitGateways
        DescribeVpcPeeringConnections DescribeSpotInstanceRequests GetEbsEncryptionByDefault
        CreateVolume DeleteVolume AttachVolume CreateSnapshot DescribeReservedInstances DetachVolume
        DeleteSnapshot StartInstances StopInstances DeleteTags AuthorizeSecurityGroupIngress
        ModifyNetworkInterfaceAttribute ModifyInstanceAttribute CreateLaunchTemplateVersion
        RevokeSecurityGroupIngress CreateSecurityGroup DescribeHosts GetConsoleOutput CreateImage
        AuthorizeSecurityGroupEgress DeleteSecurityGroup RebootInstances DeregisterImage ModifyVolume
        AllocateAddress AssociateAddress ReleaseAddress CreateRoute CreateKeyPair ReplaceRoute
        CreateVpcEndpoint ImportKeyPair DescribeManagedPrefixLists DescribeCapacityReservations
        DescribeIamInstanceProfileAssociations DescribeVpcAttribute DescribeDhcpOptions
        DescribeEgressOnlyInternetGateways DescribeCustomerGateways DescribeVpnConnections""",
    ),
    "s3": (
        "s3.amazonaws.com",
        """
        GetObject:40 PutObject:22 HeadObject:12 ListObjects:8 UploadPart:4 DeleteObject:3 ListBuckets:3
        GetBucketLocation:3 HeadBucket:2 CreateMultipartUpload:1.5 CompleteMultipartUpload:1.5
        GetBucketVersioning:1.5 GetBucketAcl:1.5 GetBucketPolicy:1.2 GetBucketPublicAccessBlock:1.2
        GetBucketEncryption:1.2 CopyObject:1 GetObjectTagging:1 GetBucketTagging:1 GetBucketLogging:0.8
        GetBucketLifecycle:0.8 GetBucketPolicyStatus:0.8 DeleteObjects:0.5 GetBucketCors:0.5
        GetBucketReplication:0.5 GetBucketNotification:0.5 GetBucketWebsite:0.4
        GetBucketObjectLockConfiguration:0.4 GetBucketOwnershipControls:0.4 GetAccountPublicAccessBlock:0.4
        PutObjectTagging:0.3 GetObjectAcl:0.3 GetBucketRequestPayment:0.2 GetAccelerateConfiguration:0.2
        AbortMultipartUpload:0.1 PutBucketTagging:0.08 PutBucketLifecycle:0.05 PutBucketPolicy:0.04
        PutBucketEncryption:0.03 PutBucketVersioning:0.03 PutBucketNotification:0.03
        PutBucketPublicAccessBlock:0.03 CreateBucket:0.03 PutBucketLogging:0.02 DeleteBucket:0.01
        PutBucketCors:0.01 PutBucketOwnershipControls:0.01 PutBucketReplication:0.005""",
    ),
    "kms": (
        "kms.amazonaws.com",
        """
        Decrypt:50 GenerateDataKey:30 DescribeKey:5 Encrypt:4 ListAliases:1.5 CreateGrant:1.2
        GenerateDataKeyWithoutPlaintext:1 ListKeys:1 GetKeyRotationStatus:0.8 GetKeyPolicy:0.6
        ReEncrypt:0.5 ListResourceTags:0.5 RetireGrant:0.5 Sign:0.5 ListGrants:0.3 GetPublicKey:0.3
        Verify:0.2 ListKeyPolicies:0.2 RevokeGrant:0.1 CreateKey:0.02 CreateAlias:0.02 TagResource:0.02
        PutKeyPolicy:0.01 EnableKeyRotation:0.01 UpdateAlias:0.005""",
    ),
    "sts": (
        "sts.amazonaws.com",
        """
        AssumeRole:60 GetCallerIdentity:30 GetSessionToken:0.5 DecodeAuthorizationMessage:0.1
        GetAccessKeyInfo:0.05""",
    ),
    "iam": (
        "iam.amazonaws.com",
        """
        GetRole:14 ListAttachedRolePolicies:8 ListRolePolicies:7 GetPolicy:6 GetPolicyVersion:6
        ListRoles:4 GetRolePolicy:4 ListPolicies:3 ListInstanceProfilesForRole:3 GetInstanceProfile:2
        ListUsers:2 GetUser:2 ListAccountAliases:2 ListAccessKeys:1.5 GetAccountSummary:1.5
        ListAttachedUserPolicies:1 ListMFADevices:1 GetAccessKeyLastUsed:1 ListUserPolicies:0.8
        ListGroupsForUser:0.8 GetAccountPasswordPolicy:0.8 ListPolicyVersions:0.8
        ListOpenIDConnectProviders:0.6 ListRoleTags:0.6 ListGroups:0.5 ListSAMLProviders:0.5
        GetOpenIDConnectProvider:0.4 ListEntitiesForPolicy:0.4 GenerateCredentialReport:0.3
        GetCredentialReport:0.3 ListVirtualMFADevices:0.3 AttachRolePolicy:0.3 PutRolePolicy:0.3
        CreateRole:0.25 GetLoginProfile:0.2 GenerateServiceLastAccessedDetails:0.2
        GetServiceLastAccessedDetails:0.2 ListServerCertificates:0.2 TagRole:0.2
        GetAccountAuthorizationDetails:0.15 CreatePolicyVersion:0.15 DeleteRole:0.12 DetachRolePolicy:0.12
        CreatePolicy:0.12 DeleteRolePolicy:0.1 DeletePolicyVersion:0.1 UpdateAssumeRolePolicy:0.08
        SimulatePrincipalPolicy:0.05 DeletePolicy:0.05 CreateInstanceProfile:0.05
        AddRoleToInstanceProfile:0.05 CreateServiceLinkedRole:0.03 UpdateRole:0.03
        RemoveRoleFromInstanceProfile:0.02 DeleteInstanceProfile:0.02 CreateAccessKey:0.02
        DeleteAccessKey:0.02 SetDefaultPolicyVersion:0.02 UpdateAccessKey:0.01 UpdateRoleDescription:0.01
        TagUser:0.01 ChangePassword:0.005 CreateOpenIDConnectProvider:0.003""",
    ),
    "logs": (
        "logs.amazonaws.com",
        """
        CreateLogStream:30 DescribeLogGroups:14 DescribeLogStreams:12 FilterLogEvents:5 GetQueryResults:5
        GetLogEvents:4 CreateLogGroup:3 StartQuery:3 DescribeMetricFilters:3 PutRetentionPolicy:2
        DescribeSubscriptionFilters:2 ListTagsLogGroup:2 ListTagsForResource:2 DescribeQueries
        DescribeResourcePolicies DeleteLogStream DescribeQueryDefinitions PutSubscriptionFilter
        DeleteLogGroup GetLogGroupFields TagResource StopQuery DescribeExportTasks PutMetricFilter
        GetLogRecord CreateExportTask StartLiveTail DeleteSubscriptionFilter PutResourcePolicy
        AssociateKmsKey DeleteRetentionPolicy DescribeDestinations DescribeAccountPolicies
        ListLogAnomalyDetectors DescribeDeliveries""",
    ),
    "ssm": (
        "ssm.amazonaws.com",
        """
        UpdateInstanceInformation:25 GetParameter:20 GetParameters:12 GetParametersByPath:10
        ListInstanceAssociations:8 DescribeInstanceInformation:5 UpdateInstanceAssociationStatus:4
        DescribeParameters:3 PutInventory:3 GetDocument:2 ListAssociations:2 DescribeAssociation:2
        PutComplianceItems:2 DescribeDocument:1.5 PutParameter:1 GetDeployablePatchSnapshotForInstance:1
        ListCommands:1 ListCommandInvocations:1 GetCommandInvocation:1 GetManifest:1
        DescribeInstancePatchStates ListDocuments GetServiceSetting ListTagsForResource SendCommand
        DescribeSessions GetConnectionStatus DescribePatchBaselines GetInventory StartSession
        DescribeEffectiveInstanceAssociations DescribeAvailablePatches DescribeMaintenanceWindows
        GetParameterHistory TerminateSession DeleteParameter ResumeSession AddTagsToResource
        DescribeActivations LabelParameterVersion CreateDocument DescribeOpsItems GetOpsSummary
        ListComplianceSummaries DescribeInstanceProperties ListResourceComplianceSummaries""",
    ),
    "secretsmanager": (
        "secretsmanager.amazonaws.com",
        """
        GetSecretValue:60 DescribeSecret:14 ListSecrets:5 GetResourcePolicy:2 ListSecretVersionIds:2
        BatchGetSecretValue:1 PutSecretValue:0.6 RotateSecret:0.4 UpdateSecret:0.3 CreateSecret:0.3
        UpdateSecretVersionStage:0.3 GetRandomPassword:0.3 TagResource:0.1 DeleteSecret:0.08
        ValidateResourcePolicy:0.02 PutResourcePolicy:0.01 RestoreSecret:0.01 CancelRotateSecret:0.005""",
    ),
    "ecr": (
        "ecr.amazonaws.com",
        """
        GetDownloadUrlForLayer:26 BatchGetImage:22 GetAuthorizationToken:18 BatchCheckLayerAvailability:14
        DescribeRepositories:5 DescribeImages:5 UploadLayerPart:4 ListImages:3 InitiateLayerUpload:2
        CompleteLayerUpload:2 PutImage:1.5 DescribeImageScanFindings:1 GetRepositoryPolicy:0.8
        ListTagsForResource:0.8 GetLifecyclePolicy:0.6 PolicyExecutionEvent:0.5 BatchDeleteImage:0.3
        DescribeRegistry:0.2 GetRegistryScanningConfiguration:0.2 StartImageScan:0.1
        DescribePullThroughCacheRules:0.1 CreateRepository:0.05 PutLifecyclePolicy:0.03 TagResource:0.03
        SetRepositoryPolicy:0.02 PutImageScanningConfiguration:0.01 DeleteRepository:0.01""",
    ),
    "dynamodb": (
        "dynamodb.amazonaws.com",
        """
        DescribeTable:30 GetItem:20 Query:16 PutItem:10 UpdateItem:8 ListTables:8 DescribeTimeToLive:6
        DescribeContinuousBackups:6 ListTagsOfResource:5 BatchGetItem:3 BatchWriteItem:2 DescribeLimits:2
        DescribeEndpoints:2 DeleteItem:1.5 Scan:1 TransactWriteItems:1 DescribeKinesisStreamingDestination:1
        DescribeTableReplicaAutoScaling DescribeContributorInsights ListBackups DescribeGlobalTable
        UpdateTable DescribeBackup DescribeExport CreateTable TagResource CreateBackup DeleteTable
        UpdateTimeToLive UpdateContinuousBackups ExportTableToPointInTime ListGlobalTables
        DescribeGlobalTableSettings ListExports DescribeImport""",
    ),
    "lambda": (
        "lambda.amazonaws.com",
        """
        Invoke:45 GetFunction20150331v2:8 GetFunctionConfiguration20150331v2:7 ListFunctions20150331:5
        GetPolicy20150331v2:5 ListVersionsByFunction20150331:3 ListTags20170331:3
        ListEventSourceMappings20150331:3 GetFunctionCodeSigningConfig:2 ListAliases20150331:2
        GetAccountSettings20160819:2 GetFunctionEventInvokeConfig:1.5 GetEventSourceMapping20150331:1
        GetLayerVersion20181031:1 GetFunctionConcurrency:1 UpdateFunctionCode20150331v2:0.8
        ListLayers20181031:0.8 GetFunctionUrlConfig:0.8 GetRuntimeManagementConfig:0.8
        UpdateFunctionConfiguration20150331v2:0.5 ListProvisionedConcurrencyConfigs:0.5
        ListFunctionUrlConfigs:0.5 GetAlias20150331:0.5 PublishVersion20150331:0.4 UpdateAlias20150331:0.2
        CreateFunction20150331:0.12 AddPermission20150331v2:0.1 TagResource20170331v2:0.1
        DeleteFunction20150331:0.06 RemovePermission20150331v2:0.05 PublishLayerVersion20181031:0.05
        CreateAlias20150331:0.03 CreateEventSourceMapping20150331:0.03 UpdateEventSourceMapping20150331:0.02
        PutFunctionConcurrency20171031:0.02 PutFunctionEventInvokeConfig:0.02 DeleteLayerVersion20181031:0.01""",
    ),
    "monitoring": (
        "monitoring.amazonaws.com",
        """
        GetMetricData:30 DescribeAlarms:16 ListMetrics:14 GetMetricStatistics:8 DescribeAlarmsForMetric:4
        ListTagsForResource:3 ListDashboards:2 GetDashboard:2 DescribeAlarmHistory:2 PutMetricAlarm:1.2
        DescribeInsightRules:1 DescribeAnomalyDetectors:1 ListMetricStreams DeleteAlarms GetMetricWidgetImage
        PutDashboard GetInsightRuleReport TagResource SetAlarmState PutCompositeAlarm EnableAlarmActions
        DisableAlarmActions PutAnomalyDetector DeleteDashboards ListManagedInsightRules GetMetricStream""",
    ),
    "elasticloadbalancing": (
        "elasticloadbalancing.amazonaws.com",
        """
        DescribeTargetHealth:30 DescribeLoadBalancers:18 DescribeTargetGroups:14 DescribeListeners:8
        DescribeRules:6 DescribeTags:6 DescribeLoadBalancerAttributes:5 DescribeTargetGroupAttributes:4
        RegisterTargets:3 DeregisterTargets:3 DescribeListenerCertificates:1 DescribeSSLPolicies
        DescribeAccountLimits ModifyTargetGroupAttributes ModifyRule AddTags CreateRule ModifyListener
        CreateTargetGroup DeleteRule DeleteTargetGroup ModifyLoadBalancerAttributes ModifyTargetGroup
        CreateLoadBalancer CreateListener DeleteLoadBalancer SetSecurityGroups DescribeTrustStores""",
    ),
    "autoscaling": (
        "autoscaling.amazonaws.com",
        """
        DescribeAutoScalingGroups:30 DescribeScalingActivities:10 DescribeAutoScalingInstances:8
        DescribeLaunchConfigurations:5 DescribePolicies:5 DescribeTags:5 DescribeScheduledActions:2
        DescribeLifecycleHooks:2 DescribeNotificationConfigurations:1.5 DescribeLoadBalancerTargetGroups:1.5
        CompleteLifecycleAction:1 DescribeInstanceRefreshes:1 DescribeWarmPool:1 SetDesiredCapacity:0.8
        UpdateAutoScalingGroup:0.5 TerminateInstanceInAutoScalingGroup:0.5 RecordLifecycleActionHeartbeat:0.5
        SetInstanceProtection:0.5 SetInstanceHealth CreateOrUpdateTags StartInstanceRefresh PutScalingPolicy
        DetachInstances AttachLoadBalancerTargetGroups CreateAutoScalingGroup PutLifecycleHook
        DeleteAutoScalingGroup SuspendProcesses ResumeProcesses DescribeAccountLimits
        DescribeTerminationPolicyTypes DescribeMetricCollectionTypes""",
    ),
    "ecs": (
        "ecs.amazonaws.com",
        """
        DescribeTasks:20 DescribeServices:18 ListTasks:14 DiscoverPollEndpoint:14 DescribeTaskDefinition:12
        DescribeClusters:8 ListServices:6 SubmitTaskStateChange:5 ListClusters:4 DescribeContainerInstances:4
        ListContainerInstances:3 ListTagsForResource:3 ListTaskDefinitions:2 SubmitContainerStateChange:2
        RunTask:2 UpdateService:1.5 RegisterTaskDefinition:1.5 StopTask:1 DescribeCapacityProviders:1
        GetTaskProtection:1 RegisterContainerInstance DeregisterTaskDefinition ListAccountSettings
        ListTaskDefinitionFamilies DescribeTaskSets UpdateTaskProtection ExecuteCommand TagResource
        UpdateContainerInstancesState StartTask CreateService DeleteService ListServicesByNamespace
        ListAttributes DescribeServiceDeployments ListServiceDeployments""",
    ),
    "eks": (
        "eks.amazonaws.com",
        """
        DescribeCluster:40 ListClusters:12 DescribeNodegroup:12 ListNodegroups:8 AssumeRoleForPodIdentity:6
        DescribeAddon:5 ListAddons:4 AccessKubernetesApi:3 DescribeAddonVersions:2 ListFargateProfiles:2
        ListAccessEntries:2 DescribeAccessEntry:1.5 ListPodIdentityAssociations:1.5 DescribeUpdate:1
        ListUpdates:1 ListAssociatedAccessPolicies:1 ListIdentityProviderConfigs:1 ListInsights
        DescribeInsight UpdateNodegroupConfig UpdateNodegroupVersion UpdateAddon TagResource
        UpdateClusterConfig CreateAccessEntry AssociateAccessPolicy DescribeClusterVersions""",
    ),
    "rds": (
        "rds.amazonaws.com",
        """
        DescribeDBInstances:30 DescribeDBClusters:18 ListTagsForResource:8 DescribeDBSnapshots:6
        DescribeDBClusterSnapshots:6 DescribeDBSubnetGroups:5 DescribeDBParameterGroups:4 DescribeEvents:4
        DescribeDBParameters:3 DescribeDBClusterParameterGroups:3 DescribeDBLogFiles:2
        DescribePendingMaintenanceActions:2 DescribeDBEngineVersions:2 DescribeOptionGroups:1.5
        DescribeGlobalClusters:1.5 DescribeOrderableDBInstanceOptions DescribeDBProxies DescribeCertificates
        DescribeEventSubscriptions DescribeAccountAttributes DescribeDBClusterEndpoints
        DescribeReservedDBInstances DescribeExportTasks DownloadDBLogFilePortion CreateDBSnapshot
        CreateDBClusterSnapshot DeleteDBSnapshot DeleteDBClusterSnapshot AddTagsToResource ModifyDBInstance
        ModifyDBCluster CopyDBSnapshot CopyDBClusterSnapshot ModifyDBParameterGroup StartExportTask
        RebootDBInstance CreateDBInstance DeleteDBInstance RestoreDBClusterFromSnapshot FailoverDBCluster
        DescribeDBProxyTargets DescribeDBClusterBacktracks DescribeBlueGreenDeployments""",
    ),
    "cloudformation": (
        "cloudformation.amazonaws.com",
        """
        DescribeStacks:30 DescribeStackEvents:14 DescribeStackResources:10 ListStacks:8 GetTemplate:6
        DescribeStackResource:6 ListStackResources:6 GetTemplateSummary:4 DescribeChangeSet:4
        ListChangeSets:2 ListExports:2 CreateChangeSet:1.5 ExecuteChangeSet:1.2 ValidateTemplate:1
        DescribeStackDriftDetectionStatus:1 ListStackSets:1 DescribeStackSet:1 ListStackInstances:1
        UpdateStack:0.8 DescribeType:0.8 DetectStackDrift DeleteChangeSet ListTypes DescribeAccountLimits
        CreateStack GetStackPolicy ListStackSetOperations ListImports DescribeStackResourceDrifts
        DeleteStack CreateUploadBucket UpdateStackSet UpdateTerminationProtection SetStackPolicy
        CreateStackInstances ContinueUpdateRollback CancelUpdateStack EstimateTemplateCost RegisterType
        DescribeStackSetOperation ListStackInstanceResourceDrifts DescribeOrganizationsAccess""",
    ),
    "glue": (
        "glue.amazonaws.com",
        """
        GetTable:25 GetPartitions:18 GetDatabase:10 GetTables:10 GetDatabases:6 GetPartition:6 GetJobRun:5
        BatchGetPartition:4 GetJobRuns:3 GetJob:3 BatchCreatePartition:3 StartJobRun:2 GetConnection:2
        GetUserDefinedFunctions:2 CreatePartition:1.5 UpdateTable:1.5 GetCrawler:1.5 GetCrawlers:1
        GetConnections:1 GetJobBookmark:1 GetDataCatalogEncryptionSettings:1 GetTags:1 UpdatePartition
        GetTableVersions GetSecurityConfiguration StartCrawler GetTriggers GetWorkflowRun GetSchemaVersion
        GetColumnStatisticsForTable GetCatalogImportStatus CreateTable GetResourcePolicy SearchTables
        DeletePartition BatchDeletePartition UpdateColumnStatisticsForTable DeleteTable StartWorkflowRun
        GetDevEndpoints UpdateJob BatchStopJobRun GetMLTransforms CreateJob CreateDatabase UpdateCrawler
        GetDataQualityResult ListDataQualityRulesets GetBlueprintRun ListSessions GetUnfilteredTableMetadata""",
    ),
    "athena": (
        "athena.amazonaws.com",
        """
        GetQueryExecution:40 GetQueryResults:20 StartQueryExecution:18 GetWorkGroup:4 ListQueryExecutions:3
        BatchGetQueryExecution:3 ListWorkGroups:2 ListDataCatalogs:2 ListDatabases:2 ListTableMetadata:2
        GetTableMetadata:2 GetDataCatalog:1.5 ListNamedQueries:1 GetNamedQuery:1 GetQueryRuntimeStatistics:1
        GetDatabase:1 StopQueryExecution BatchGetNamedQuery ListTagsForResource ListEngineVersions
        ListPreparedStatements GetPreparedStatement CreateNamedQuery CreatePreparedStatement
        DeleteNamedQuery UpdateWorkGroup CreateWorkGroup ListCapacityReservations ListNotebookMetadata""",
    ),
    "sqs": (
        "sqs.amazonaws.com",
        """
        GetQueueAttributes:30 ReceiveMessage:20 GetQueueUrl:14 SendMessage:14 DeleteMessage:12 ListQueues:10
        ListQueueTags:6 SendMessageBatch:3 DeleteMessageBatch:3 ListDeadLetterSourceQueues:2
        ChangeMessageVisibility:1.5 SetQueueAttributes:0.5 CreateQueue:0.3 DeleteQueue:0.1 TagQueue:0.1
        ListMessageMoveTasks:0.1 PurgeQueue:0.03 UntagQueue:0.01 AddPermission:0.01 StartMessageMoveTask:0.01""",
    ),
    "sns": (
        "sns.amazonaws.com",
        """
        Publish:30 GetTopicAttributes:14 ListTopics:8 ListSubscriptionsByTopic:8 GetSubscriptionAttributes:5
        ListTagsForResource:5 ListSubscriptions:4 PublishBatch:2 GetDataProtectionPolicy:1
        Subscribe:0.5 CreateTopic:0.5 GetSMSAttributes:0.5 ListPlatformApplications:0.5
        GetEndpointAttributes:0.3 Unsubscribe:0.2 SetTopicAttributes:0.2 GetSMSSandboxAccountStatus:0.2
        DeleteTopic:0.1 SetSubscriptionAttributes:0.1 TagResource:0.1 ListSMSSandboxPhoneNumbers:0.1
        ConfirmSubscription:0.05 ListPhoneNumbersOptedOut:0.05 CheckIfPhoneNumberIsOptedOut:0.05
        AddPermission:0.01""",
    ),
    "route53": (
        "route53.amazonaws.com",
        """
        ListResourceRecordSets:22 ListHostedZones:16 GetHostedZone:14 ListTagsForResource:8 GetChange:6
        ChangeResourceRecordSets:3 ListHealthChecks:3 ListHostedZonesByName:3 GetHealthCheck:2
        GetHostedZoneCount:2 GetHealthCheckStatus:1 ListQueryLoggingConfigs:1 GetDNSSEC:1
        ListTrafficPolicies ListHostedZonesByVPC ListReusableDelegationSets GetAccountLimit
        ListVPCAssociationAuthorizations UpdateHealthCheck TestDNSAnswer CreateHealthCheck
        ChangeTagsForResource AssociateVPCWithHostedZone DeleteHealthCheck CreateHostedZone
        ListCidrCollections GetHostedZoneLimit ListTrafficPolicyInstances""",
    ),
    "cloudtrail": (
        "cloudtrail.amazonaws.com",
        """
        DescribeTrails:30 GetTrailStatus:22 LookupEvents:14 GetEventSelectors:12 ListTrails:6 ListTags:5
        GetTrail:4 GetInsightSelectors:3 ListEventDataStores:2 GetEventDataStore:1 ListPublicKeys:0.5
        ListChannels:0.5 DescribeQuery:0.5 GetQueryResults:0.5 StartQuery:0.3 ListQueries:0.3
        GetResourcePolicy:0.3 ListImports:0.1 ListInsightsMetricData:0.1 AddTags:0.02""",
    ),
    "config": (
        "config.amazonaws.com",
        """
        DescribeConfigRules:14 PutEvaluations:12 DescribeComplianceByConfigRule:10
        GetComplianceDetailsByConfigRule:10 DescribeConfigurationRecorders:8
        DescribeConfigurationRecorderStatus:8 BatchGetResourceConfig:8 DescribeDeliveryChannels:6
        ListDiscoveredResources:6 GetResourceConfigHistory:5 DescribeConfigRuleEvaluationStatus:5
        GetComplianceSummaryByConfigRule:3 GetDiscoveredResourceCounts:3 SelectResourceConfig:3
        DescribeConformancePacks:2 DescribeDeliveryChannelStatus:2 SelectAggregateResourceConfig:2
        GetComplianceDetailsByResource:2 DescribeConfigurationAggregators:1.5 DescribeComplianceByResource:1.5
        DescribeAggregateComplianceByConfigRules DescribeRemediationConfigurations ListTagsForResource
        DescribeOrganizationConfigRules DescribePendingAggregationRequests DescribeRetentionConfigurations
        StartConfigRulesEvaluation PutConfigRule DeleteConfigRule DescribeConformancePackStatus
        GetAggregateDiscoveredResourceCounts ListAggregateDiscoveredResources ListStoredQueries""",
    ),
    "tagging": (
        "tagging.amazonaws.com",
        """
        GetResources:80 GetTagKeys:8 GetTagValues:8 TagResources:2 GetComplianceSummary:1
        UntagResources:0.3 DescribeReportCreation:0.3""",
    ),
    "organizations": (
        "organizations.amazonaws.com",
        """
        DescribeOrganization:30 ListAccounts:20 DescribeAccount:12 ListOrganizationalUnitsForParent:8
        ListAccountsForParent:8 ListRoots:6 ListParents:5 ListPolicies:4 ListTagsForResource:4
        DescribePolicy:3 ListPoliciesForTarget:3 ListAWSServiceAccessForOrganization:3
        ListDelegatedAdministrators:3 ListChildren:2 DescribeOrganizationalUnit:2 ListTargetsForPolicy:1
        ListDelegatedServicesForAccount:1 DescribeEffectivePolicy ListCreateAccountStatus
        DescribeResourcePolicy ListHandshakesForAccount TagResource UpdatePolicy AttachPolicy
        EnableAWSServiceAccess MoveAccount DescribeHandshake ListHandshakesForOrganization""",
    ),
    "sso": (
        "sso.amazonaws.com",
        """
        ListInstances:14 DescribePermissionSet:12 ListPermissionSets:10 ListAccountAssignments:10
        ListPermissionSetsProvisionedToAccount:8 ListManagedPoliciesInPermissionSet:6
        GetInlinePolicyForPermissionSet:5 ListTagsForResource:4 DescribeRegisteredRegions:3
        ListDirectoryAssociations:3 GetSSOStatus:3 SearchGroups:3 SearchUsers:3 ListGroupsForUser:2
        DescribeGroups:2 DescribeUsers:2 ListMembersInGroup:2 DescribePermissionsPolicies:1
        ListAccountsForProvisionedPermissionSet:1 ListApplications:1 DescribeApplication
        ListApplicationAssignments GetPermissionsBoundaryForPermissionSet ListTrustedTokenIssuers
        ListCustomerManagedPolicyReferencesInPermissionSet ProvisionPermissionSet CreateAccountAssignment
        DeleteAccountAssignment AttachManagedPolicyToPermissionSet DescribeAccountAssignmentCreationStatus
        ListAccountAssignmentCreationStatus DescribeInstanceAccessControlAttributeConfiguration""",
    ),
    "apigateway": (
        "apigateway.amazonaws.com",
        """
        GetRestApis:20 GetResources:12 GetStages:12 GetDeployments:8 GetRestApi:8 GetStage:6 GetApiKeys:4
        GetUsagePlans:4 GetDomainNames:4 GetAccount:3 GetVpcLinks:3 GetAuthorizers:3 GetBasePathMappings:2
        GetTags:2 GetApis:2 GetRoutes:2 GetIntegrations:2 CreateDeployment:1 UpdateStage:0.8
        GetDocumentationParts GetModels GetRequestValidators GetGatewayResponses GetUsage UpdateRestApi
        PutIntegration PutMethod CreateResource GetClientCertificates PutRestApi UpdateDomainName
        CreateStage DeleteDeployment GetExport TagResource UpdateUsagePlan GetSdkTypes ImportRestApi""",
    ),
    "cloudfront": (
        "cloudfront.amazonaws.com",
        """
        ListDistributions:20 GetDistribution:16 GetDistributionConfig:10 ListTagsForResource:8
        CreateInvalidation:6 GetInvalidation:5 ListInvalidations:4 ListCachePolicies:3 GetCachePolicy:3
        ListOriginRequestPolicies:2 ListFunctions:2 GetOriginAccessControl:2 ListOriginAccessControls:2
        ListCloudFrontOriginAccessIdentities:1.5 GetResponseHeadersPolicy:1 ListResponseHeadersPolicies:1
        DescribeFunction GetMonitoringSubscription UpdateDistribution GetFunction ListKeyGroups
        ListPublicKeys ListRealtimeLogConfigs GetOriginRequestPolicy ListFieldLevelEncryptionConfigs
        TagResource PublishFunction UpdateFunction ListDistributionsByWebACLId ListStreamingDistributions""",
    ),
    "acm": (
        "acm.amazonaws.com",
        """
        ListCertificates:30 DescribeCertificate:30 ListTagsForCertificate:14 GetCertificate:6
        GetAccountConfiguration:2 RequestCertificate:0.5 AddTagsToCertificate:0.3 RenewCertificate:0.1
        DeleteCertificate:0.1 ExportCertificate:0.02 UpdateCertificateOptions:0.02""",
    ),
    "events": (
        "events.amazonaws.com",
        """
        ListRules:20 DescribeRule:16 ListTargetsByRule:14 ListEventBuses:6 DescribeEventBus:5
        ListTagsForResource:5 ListRuleNamesByTarget:3 PutRule:2 PutTargets:2 ListArchives:1
        ListConnections:1 DescribeApiDestination:1 ListReplays RemoveTargets DeleteRule EnableRule
        DisableRule ListApiDestinations DescribeConnection ListEventSources TagResource PutPermission
        TestEventPattern ListEndpoints DescribeArchive ListPartnerEventSources""",
    ),
    "states": (
        "states.amazonaws.com",
        """
        DescribeExecution:24 StartExecution:16 ListExecutions:10 DescribeStateMachine:10 GetExecutionHistory:8
        ListStateMachines:6 SendTaskSuccess:4 SendTaskHeartbeat:3 GetActivityTask:3
        DescribeStateMachineForExecution:2 ListTagsForResource:2 SendTaskFailure:1 StopExecution:0.5
        UpdateStateMachine:0.3 ListActivities:0.3 DescribeActivity:0.3 StartSyncExecution:0.3
        CreateStateMachine:0.05 ListStateMachineVersions:0.2 ListMapRuns:0.2 DescribeMapRun:0.2
        TagResource:0.05 RedriveExecution:0.02 PublishStateMachineVersion:0.02 ListStateMachineAliases:0.1""",
    ),
    "kinesis": (
        "kinesis.amazonaws.com",
        """
        DescribeStream:24 DescribeStreamSummary:20 ListShards:14 ListStreams:10 ListTagsForStream:6
        DescribeStreamConsumer:3 ListStreamConsumers:3 DescribeLimits:2 RegisterStreamConsumer:0.3
        UpdateShardCount:0.2 IncreaseStreamRetentionPeriod:0.1 EnableEnhancedMonitoring:0.1 CreateStream:0.1
        StartStreamEncryption:0.05 DeleteStream:0.03 AddTagsToStream:0.05 UpdateStreamMode:0.02
        DecreaseStreamRetentionPeriod:0.02 MergeShards:0.01 SplitShard:0.01 GetResourcePolicy:0.2""",
    ),
    "firehose": (
        "firehose.amazonaws.com",
        """
        DescribeDeliveryStream:50 ListDeliveryStreams:20 ListTagsForDeliveryStream:12 UpdateDestination:1
        TagDeliveryStream:0.3 CreateDeliveryStream:0.2 StartDeliveryStreamEncryption:0.1
        DeleteDeliveryStream:0.05 UntagDeliveryStream:0.02 StopDeliveryStreamEncryption:0.005""",
    ),
    "elasticache": (
        "elasticache.amazonaws.com",
        """
        DescribeCacheClusters:26 DescribeReplicationGroups:20 ListTagsForResource:8 DescribeEvents:6
        DescribeCacheSubnetGroups:5 DescribeCacheParameterGroups:4 DescribeSnapshots:4
        DescribeServiceUpdates:3 DescribeUpdateActions:3 DescribeCacheEngineVersions:2 DescribeUsers:2
        DescribeUserGroups:2 DescribeServerlessCaches:2 DescribeReservedCacheNodes
        DescribeGlobalReplicationGroups DescribeCacheParameters CreateSnapshot ModifyReplicationGroup
        DeleteSnapshot AddTagsToResource ModifyCacheCluster TestFailover DescribeServerlessCacheSnapshots
        DescribeCacheSecurityGroups DescribeEngineDefaultParameters ListAllowedNodeTypeModifications""",
    ),
    "es": (
        "es.amazonaws.com",
        """
        DescribeDomain:24 ListDomainNames:16 DescribeDomains:12 DescribeDomainConfig:8 ListTags:8
        DescribeDomainChangeProgress:4 GetCompatibleVersions:3 DescribeDomainHealth:3 DescribeDomainNodes:3
        ListVpcEndpoints:2 DescribePackages:2 ListVersions:2 GetUpgradeStatus:2 DescribeReservedInstances
        DescribeInboundConnections DescribeDomainAutoTunes ListScheduledActions UpdateDomainConfig AddTags
        UpgradeDomain ListDomainMaintenances GetUpgradeHistory DescribeOutboundConnections
        ListInstanceTypeDetails DescribeInstanceTypeLimits ListPackagesForDomain""",
    ),
    "redshift": (
        "redshift.amazonaws.com",
        """
        DescribeClusters:30 DescribeClusterSnapshots:10 DescribeLoggingStatus:8 DescribeTags:8
        DescribeClusterParameterGroups:6 DescribeClusterSubnetGroups:6 GetClusterCredentials:6
        DescribeEvents:4 DescribeClusterParameters:3 DescribeStorage:2 DescribeScheduledActions:2
        DescribeUsageLimits:2 GetClusterCredentialsWithIAM:2 DescribeReservedNodes DescribeEventSubscriptions
        DescribeNodeConfigurationOptions DescribeSnapshotSchedules CreateClusterSnapshot PauseCluster
        ResumeCluster ModifyCluster DescribeDataShares DescribeEndpointAccess DescribeClusterVersions
        DescribeOrderableClusterOptions DescribeAccountAttributes DescribeHsmConfigurations""",
    ),
    "sagemaker": (
        "sagemaker.amazonaws.com",
        """
        DescribeTrainingJob:16 ListTrainingJobs:8 DescribeEndpoint:10 ListEndpoints:6 DescribeProcessingJob:6
        ListTags:6 DescribeModel:4 ListModels:4 DescribeEndpointConfig:4 DescribePipelineExecution:4
        ListPipelineExecutions:3 ListPipelineExecutionSteps:3 CreateTrainingJob:2 CreateProcessingJob:2
        DescribeNotebookInstance:2 ListNotebookInstances:2 ListProcessingJobs:2 DescribeDomain:2 ListApps:2
        DescribeUserProfile:2 Search:2 DescribeFeatureGroup DescribeTransformJob ListExperiments
        ListModelPackages DescribeModelPackage StartPipelineExecution CreatePresignedDomainUrl
        CreateTransformJob AddTags StopTrainingJob CreateModel UpdateEndpoint
        CreatePresignedNotebookInstanceUrl ListTrials DescribeTrialComponent ListTrialComponents
        DescribeAutoMLJob ListInferenceRecommendationsJobs DescribeSpace ListSpaces DescribeImage""",
    ),
    "guardduty": (
        "guardduty.amazonaws.com",
        """
        ListDetectors:20 GetDetector:14 ListFindings:12 GetFindings:10 GetFindingsStatistics:6
        ListMembers:5 GetAdministratorAccount:4 GetMasterAccount:3 DescribeOrganizationConfiguration:3
        ListIPSets:2 ListThreatIntelSets:2 ListFilters:2 ListPublishingDestinations:2 ListCoverage:2
        GetCoverageStatistics:1 GetUsageStatistics:1 ListTagsForResource:1 DescribeMalwareScans
        GetMalwareScanSettings GetMemberDetectors ListOrganizationAdminAccounts ArchiveFindings
        UpdateFindingsFeedback GetRemainingFreeTrialDays DescribePublishingDestination GetFilter""",
    ),
    "securityhub": (
        "securityhub.amazonaws.com",
        """
        GetFindings:24 BatchImportFindings:20 DescribeHub:8 GetEnabledStandards:8 DescribeStandardsControls:6
        GetInsights:4 GetInsightResults:3 ListMembers:3 BatchUpdateFindings:3 GetAdministratorAccount:2
        DescribeStandards:2 ListEnabledProductsForImport:2 DescribeOrganizationConfiguration:2
        ListSecurityControlDefinitions:2 BatchGetSecurityControls:2 ListStandardsControlAssociations:2
        GetFindingHistory GetMasterAccount ListFindingAggregators DescribeActionTargets ListAutomationRules
        DescribeProducts ListInvitations ListTagsForResource BatchGetStandardsControlAssociations
        UpdateFindings GetFindingAggregator ListConfigurationPolicies GetConfigurationPolicyAssociation""",
    ),
    "access-analyzer": (
        "access-analyzer.amazonaws.com",
        """
        ListAnalyzers:22 ListFindings:16 ValidatePolicy:14 GetFinding:8 GetAnalyzer:6 ListFindingsV2:5
        ListArchiveRules:3 GetFindingsStatistics:2 ListAccessPreviews:2 CheckNoNewAccess:2
        ListPolicyGenerations:1 ListTagsForResource:1 StartResourceScan GetGeneratedPolicy
        StartPolicyGeneration CheckAccessNotGranted GetFindingV2 GetAnalyzedResource ListAnalyzedResources
        ApplyArchiveRule GetAccessPreview CheckNoPublicAccess GetFindingRecommendation""",
    ),
    "health": (
        "health.amazonaws.com",
        """
        DescribeEvents:30 DescribeEventAggregates:20 DescribeEventDetails:12 DescribeAffectedEntities:10
        DescribeEventTypes:6 DescribeEntityAggregates:5 DescribeEventsForOrganization:3
        DescribeAffectedAccountsForOrganization:2 DescribeHealthServiceStatusForOrganization:2
        DescribeEventDetailsForOrganization:1 DescribeAffectedEntitiesForOrganization:1""",
    ),
    "ce": (
        "ce.amazonaws.com",
        """
        GetCostAndUsage:40 GetDimensionValues:12 GetCostForecast:8 GetReservationUtilization:5
        GetSavingsPlansUtilization:5 GetTags:5 GetCostCategories:4 GetAnomalies:3
        GetRightsizingRecommendation:3 GetSavingsPlansCoverage:3 GetReservationCoverage:3 GetUsageForecast:2
        ListCostAllocationTags:2 GetAnomalyMonitors:2 GetAnomalySubscriptions:1
        GetCostAndUsageWithResources:1 DescribeCostCategoryDefinition ListCostCategoryDefinitions
        GetSavingsPlansPurchaseRecommendation GetReservationPurchaseRecommendation DescribeReport
        GetSavingsPlansUtilizationDetails ListSavingsPlansPurchaseRecommendationGeneration GetApproximateUsageRecords""",
    ),
    "servicequotas": (
        "servicequotas.amazonaws.com",
        """
        ListServiceQuotas:40 GetServiceQuota:30 ListAWSDefaultServiceQuotas:10 ListServices:8
        GetAWSDefaultServiceQuota:6 ListRequestedServiceQuotaChangeHistory:3
        ListRequestedServiceQuotaChangeHistoryByQuota:1 GetRequestedServiceQuotaChange:1
        RequestServiceQuotaIncrease:0.3 GetAssociationForServiceQuotaTemplate:0.3""",
    ),
    "support": (
        "support.amazonaws.com",
        """
        DescribeTrustedAdvisorChecks:24 DescribeTrustedAdvisorCheckResult:20 DescribeCases:14
        DescribeTrustedAdvisorCheckSummaries:8 DescribeSeverityLevels:6 DescribeServices:6
        RefreshTrustedAdvisorCheck:4 DescribeCommunications:4 DescribeTrustedAdvisorCheckRefreshStatuses:3
        DescribeSupportLevel:2 DescribeCreateCaseOptions:1 AddCommunicationToCase:0.5 CreateCase:0.3
        ResolveCase:0.2 DescribeAttachment:0.2 AddAttachmentsToSet:0.1""",
    ),
    "wafv2": (
        "wafv2.amazonaws.com",
        """
        ListWebACLs:20 GetWebACL:16 ListResourcesForWebACL:8 GetWebACLForResource:8 ListIPSets:5 GetIPSet:5
        ListRuleGroups:4 GetRuleGroup:3 GetLoggingConfiguration:3 ListLoggingConfigurations:2
        ListTagsForResource:2 GetSampledRequests:2 UpdateIPSet:1 ListAvailableManagedRuleGroups:1
        ListRegexPatternSets DescribeManagedRuleGroup GetRateBasedStatementManagedKeys CheckCapacity
        UpdateWebACL ListManagedRuleSets GetPermissionPolicy AssociateWebACL GetRegexPatternSet
        ListAvailableManagedRuleGroupVersions GetManagedRuleSet DescribeManagedProductsByVendor""",
    ),
    "backup": (
        "backup.amazonaws.com",
        """
        ListBackupJobs:16 DescribeBackupJob:14 ListBackupVaults:8 ListRecoveryPointsByBackupVault:8
        DescribeBackupVault:6 ListBackupPlans:5 GetBackupPlan:5 BackupJobStarted:5 BackupJobCompleted:5
        RecoveryPointCreated:5 ListBackupSelections:4 StartBackupJob:4 DescribeRecoveryPoint:4
        ListCopyJobs:2 DescribeCopyJob:2 ListProtectedResources:2 ListRestoreJobs:2 ListTags:2
        DescribeProtectedResource DescribeRestoreJob GetBackupSelection DescribeRegionSettings
        DescribeGlobalSettings ListRecoveryPointsByResource GetBackupVaultAccessPolicy
        GetBackupVaultNotifications StartCopyJob ListReportPlans ListFrameworks UpdateBackupPlan
        GetRecoveryPointRestoreMetadata StartRestoreJob ListBackupPlanVersions ListLegalHolds""",
    ),
    "xray": (
        "xray.amazonaws.com",
        """
        GetSamplingRules:30 GetSamplingTargets:24 GetTraceSummaries:10 BatchGetTraces:8 GetServiceGraph:6
        GetGroups:4 GetEncryptionConfig:3 GetInsightSummaries:2 GetTraceGraph:2 GetGroup:1
        GetTimeSeriesServiceStatistics:1 ListTagsForResource:1 GetSamplingStatisticSummaries
        ListResourcePolicies GetInsight UpdateSamplingRule CreateGroup CreateSamplingRule
        PutEncryptionConfig GetTraceSegmentDestination GetIndexingRules""",
    ),
    "appconfig": (
        "appconfig.amazonaws.com",
        """
        StartConfigurationSession:30 ListApplications:10 GetApplication:8 ListEnvironments:8 GetEnvironment:6
        ListConfigurationProfiles:6 GetConfigurationProfile:5 ListDeployments:5 GetDeployment:5
        ListDeploymentStrategies:2 GetDeploymentStrategy:2 ListHostedConfigurationVersions:2
        GetHostedConfigurationVersion:2 StartDeployment:1 CreateHostedConfigurationVersion:1
        ListTagsForResource ListExtensions ListExtensionAssociations ValidateConfiguration StopDeployment
        UpdateConfigurationProfile UpdateEnvironment GetAccountSettings GetExtension""",
    ),
    "cognito-idp": (
        "cognito-idp.amazonaws.com",
        """
        InitiateAuth:24 RespondToAuthChallenge:12 GetUser:10 AdminGetUser:8 DescribeUserPool:6
        ListUsers:5 DescribeUserPoolClient:5 AdminInitiateAuth:4 ListUserPoolClients:3 ListUserPools:3
        GlobalSignOut:3 RevokeToken:3 GetTokensFromRefreshToken:3 SignUp:2 ConfirmSignUp:2 ForgotPassword:2
        ConfirmForgotPassword:1.5 AdminListGroupsForUser:1.5 UpdateUserAttributes:1 ListGroups:1
        GetUserPoolMfaConfig ListIdentityProviders AdminUpdateUserAttributes DescribeIdentityProvider
        VerifyUserAttribute ChangePassword AdminCreateUser ListUsersInGroup AdminAddUserToGroup
        AdminSetUserPassword AdminRespondToAuthChallenge DescribeUserPoolDomain ListResourceServers
        AdminUserGlobalSignOut AdminResetUserPassword AdminDisableUser AdminEnableUser
        GetSigningCertificate UpdateUserPoolClient AdminDeleteUser ResendConfirmationCode GetCSVHeader""",
    ),
    "ses": (
        "ses.amazonaws.com",
        """
        GetAccount:14 ListEmailIdentities:12 GetEmailIdentity:12 GetSendQuota:10 GetSendStatistics:8
        ListIdentities:6 GetIdentityVerificationAttributes:5 GetIdentityDkimAttributes:4
        ListConfigurationSets:4 GetConfigurationSet:3 ListSuppressedDestinations:3
        GetSuppressedDestination:2 ListTemplates:2 GetTemplate:2 PutSuppressedDestination:1
        GetIdentityPolicies ListEmailTemplates GetConfigurationSetEventDestinations ListContactLists
        GetDedicatedIps ListDedicatedIpPools DeleteSuppressedDestination GetDeliverabilityDashboardOptions
        ListReceiptRuleSets DescribeActiveReceiptRuleSet CreateEmailIdentity UpdateTemplate
        PutEmailIdentityDkimAttributes GetIdentityNotificationAttributes GetIdentityMailFromDomainAttributes""",
    ),
    "elasticmapreduce": (
        "elasticmapreduce.amazonaws.com",
        """
        ListClusters:20 DescribeCluster:20 ListSteps:14 DescribeStep:10 ListInstances:6
        ListInstanceGroups:5 ListInstanceFleets:4 AddJobFlowSteps:3 ListBootstrapActions:2
        GetManagedScalingPolicy:2 RunJobFlow:1.5 TerminateJobFlows:1.5 DescribeSecurityConfiguration:1
        ListSecurityConfigurations GetBlockPublicAccessConfiguration GetAutoTerminationPolicy
        ListReleaseLabels ModifyInstanceGroups DescribeReleaseLabel CancelSteps AddTags ListStudios
        SetTerminationProtection ListNotebookExecutions DescribeNotebookExecution ModifyCluster
        PutManagedScalingPolicy StartNotebookExecution GetClusterSessionCredentials ListSupportedInstanceTypes""",
    ),
    "lakeformation": (
        "lakeformation.amazonaws.com",
        """
        GetDataAccess:40 GetDataLakeSettings:10 ListPermissions:10 GetResourceLFTags:8 ListResources:5
        DescribeResource:5 GetEffectivePermissionsForPath:4 GetTemporaryGlueTableCredentials:4
        ListLFTags:3 GetLFTag:2 SearchTablesByLFTags:2 GetQueryState:2 StartQueryPlanning:2 GetWorkUnits:2
        GetTemporaryGluePartitionCredentials:1 BatchGrantPermissions:0.5 GrantPermissions:0.5
        ListDataCellsFilter:0.5 GetDataLakePrincipal:0.5 RevokePermissions:0.2 AddLFTagsToResource:0.2
        RegisterResource:0.05 UpdateResource:0.05 ListLakeFormationOptIns:0.2 SearchDatabasesByLFTags:0.2""",
    ),
    "codebuild": (
        "codebuild.amazonaws.com",
        """
        BatchGetBuilds:30 StartBuild:10 ListBuildsForProject:10 BatchGetProjects:10 ListProjects:8
        ListBuilds:4 StopBuild:1 BatchGetReports:2 ListReportsForReportGroup:1 ListReportGroups:1
        UpdateProject:0.3 RetryBuild:0.3 ListSourceCredentials:0.5 BatchGetBuildBatches:0.5
        ListCuratedEnvironmentImages:0.5 CreateProject:0.05 DeleteProject:0.02 ListSharedProjects:0.2
        GetResourcePolicy:0.2 InvalidateProjectCache:0.05 BatchGetReportGroups:0.3 DescribeTestCases:0.3""",
    ),
    "ram": (
        "ram.amazonaws.com",
        """
        ListResources:24 GetResourceShares:20 ListPrincipals:12 GetResourceShareAssociations:10
        ListResourceSharePermissions:6 GetResourceShareInvitations:5 ListPermissions:4 GetPermission:3
        ListResourceTypes:3 GetResourcePolicies:2 ListPermissionVersions:1 ListPendingInvitationResources:1
        AssociateResourceShare:0.1 CreateResourceShare:0.05 TagResource:0.05
        ListPermissionAssociations:0.3 ListReplacePermissionAssociationsWork:0.1""",
    ),
}

# Services whose events are only recorded in us-east-1.
GLOBAL_SERVICES = frozenset(
    ("iam", "route53", "cloudfront", "organizations", "sso", "ce", "health", "support")
)

# Object- and item-level calls: CloudTrail data events.
DATA_EVENTS = frozenset(
    (
        "GetObject",
        "PutObject",
        "HeadObject",
        "DeleteObject",
        "ListObjects",
        "CopyObject",
        "UploadPart",
        "CreateMultipartUpload",
        "CompleteMultipartUpload",
        "AbortMultipartUpload",
        "GetObjectTagging",
        "PutObjectTagging",
        "GetObjectAcl",
        "DeleteObjects",
        "Invoke",
        "GetItem",
        "Query",
        "PutItem",
        "UpdateItem",
        "BatchGetItem",
        "BatchWriteItem",
        "Scan",
        "DeleteItem",
        "TransactWriteItems",
        "SendMessage",
        "ReceiveMessage",
        "DeleteMessage",
        "SendMessageBatch",
        "DeleteMessageBatch",
        "ChangeMessageVisibility",
        "Publish",
        "PublishBatch",
    )
)

# Events AWS itself emits, with no caller API request behind them.
SERVICE_EVENTS = frozenset(
    (
        "PolicyExecutionEvent",
        "BackupJobStarted",
        "BackupJobCompleted",
        "RecoveryPointCreated",
        "AccessKubernetesApi",
    )
)

_READ_PREFIXES = (
    "Describe",
    "List",
    "Get",
    "Head",
    "BatchGet",
    "Lookup",
    "Search",
    "Select",
    "Query",
    "Scan",
    "Check",
    "Validate",
    "Simulate",
    "Estimate",
    "Discover",
    "Test",
    "Download",
    "BatchCheck",
    "Filter",
    "Decode",
    "Receive",
)
_READ_NAMES = frozenset(
    (
        "Decrypt",
        "Encrypt",
        "GenerateDataKey",
        "GenerateDataKeyWithoutPlaintext",
        "ReEncrypt",
        "Sign",
        "Verify",
        "AssumeRole",
        "AssumeRoleWithWebIdentity",
        "AssumeRoleWithSAML",
        "AssumeRoleForPodIdentity",
        "GenerateCredentialReport",
        "GenerateServiceLastAccessedDetails",
        "InitiateAuth",
        "AdminInitiateAuth",
        "AdminGetUser",
        "AdminListGroupsForUser",
        "AccessKubernetesApi",
    )
)


def is_read_only(name: str) -> bool:
    """Whether CloudTrail marks this call `readOnly`."""
    return name in _READ_NAMES or name.startswith(_READ_PREFIXES)


# How much each kind of caller uses each service.
MIXES = {
    "compute": {
        "s3": 30,
        "kms": 18,
        "dynamodb": 8,
        "secretsmanager": 5,
        "ssm": 6,
        "sqs": 6,
        "sns": 3,
        "logs": 5,
        "sts": 3,
        "ecr": 5,
        "monitoring": 2,
        "xray": 2,
        "appconfig": 2,
        "lambda": 2,
        "states": 1,
        "cognito-idp": 1,
        "ses": 0.5,
        "kinesis": 1,
        "events": 0.5,
    },
    "lambda": {
        "logs": 10,
        "s3": 25,
        "kms": 15,
        "dynamodb": 12,
        "secretsmanager": 5,
        "sqs": 8,
        "sns": 4,
        "sts": 2,
        "lambda": 6,
        "events": 2,
        "states": 3,
        "ssm": 4,
        "xray": 2,
        "kinesis": 1,
        "cognito-idp": 1,
        "ses": 1,
    },
    "node": {
        "ec2": 30,
        "ecr": 28,
        "sts": 5,
        "eks": 4,
        "ssm": 12,
        "kms": 4,
        "s3": 4,
        "autoscaling": 5,
        "elasticloadbalancing": 4,
        "logs": 4,
    },
    "controller": {
        "ec2": 26,
        "elasticloadbalancing": 22,
        "autoscaling": 14,
        "eks": 6,
        "route53": 8,
        "sts": 4,
        "acm": 3,
        "wafv2": 2,
        "tagging": 4,
        "iam": 2,
        "logs": 6,
        "kms": 3,
    },
    "deploy": {
        "iam": 14,
        "ec2": 16,
        "s3": 10,
        "cloudformation": 10,
        "lambda": 8,
        "ecs": 9,
        "ecr": 6,
        "kms": 4,
        "logs": 6,
        "ssm": 4,
        "sts": 4,
        "route53": 3,
        "elasticloadbalancing": 4,
        "rds": 3,
        "dynamodb": 3,
        "apigateway": 2,
        "cloudfront": 1,
        "acm": 1,
        "events": 2,
        "sns": 1,
        "sqs": 1,
        "secretsmanager": 2,
        "wafv2": 0.5,
        "codebuild": 2,
        "autoscaling": 2,
        "eks": 1,
        "elasticache": 1,
        "cloudtrail": 0.3,
        "config": 0.3,
        "kinesis": 0.5,
        "firehose": 0.3,
        "states": 0.5,
        "appconfig": 0.5,
    },
    "data": {
        "s3": 40,
        "glue": 18,
        "athena": 10,
        "kms": 10,
        "logs": 3,
        "sts": 2,
        "redshift": 2,
        "lakeformation": 4,
        "elasticmapreduce": 3,
        "sagemaker": 3,
        "dynamodb": 1,
        "secretsmanager": 1.5,
        "ssm": 1,
        "kinesis": 1,
        "firehose": 0.5,
        "states": 0.5,
    },
    "monitor": {
        "ec2": 20,
        "monitoring": 18,
        "tagging": 8,
        "rds": 6,
        "elasticloadbalancing": 6,
        "lambda": 6,
        "s3": 6,
        "iam": 6,
        "cloudtrail": 3,
        "config": 6,
        "logs": 5,
        "autoscaling": 3,
        "dynamodb": 3,
        "sqs": 2,
        "sns": 2,
        "ecs": 3,
        "eks": 1,
        "kms": 2,
        "organizations": 1,
        "guardduty": 2,
        "securityhub": 2,
        "access-analyzer": 1,
        "health": 1,
        "support": 1,
        "ce": 1,
        "elasticache": 2,
        "es": 1.5,
        "redshift": 1,
        "apigateway": 1,
        "cloudfront": 1,
        "acm": 1,
        "wafv2": 1,
        "backup": 1,
        "kinesis": 1,
        "firehose": 0.5,
        "servicequotas": 1,
        "ram": 0.3,
    },
    "backup": {
        "backup": 40,
        "ec2": 14,
        "rds": 12,
        "dynamodb": 8,
        "s3": 6,
        "kms": 12,
        "tagging": 4,
        "sts": 2,
        "iam": 2,
    },
    "storage": {
        "s3": 62,
        "kms": 14,
        "sts": 5,
        "glue": 4,
        "athena": 4,
        "logs": 2,
        "secretsmanager": 2,
        "ssm": 2,
        "dynamodb": 2,
        "sqs": 1.5,
        "sns": 1.5,
    },
    "console": {
        "ec2": 16,
        "s3": 9,
        "iam": 6,
        "monitoring": 10,
        "logs": 10,
        "lambda": 6,
        "ecs": 6,
        "rds": 4,
        "cloudformation": 4,
        "dynamodb": 3,
        "kms": 2,
        "ssm": 4,
        "secretsmanager": 2,
        "health": 3,
        "ce": 2,
        "tagging": 2,
        "servicequotas": 1,
        "cloudtrail": 1.5,
        "organizations": 1,
        "support": 0.5,
        "athena": 3,
        "glue": 2,
        "sqs": 2,
        "sns": 1,
        "apigateway": 1,
        "route53": 1,
        "eks": 1.5,
        "ecr": 2,
        "elasticloadbalancing": 2,
        "autoscaling": 1,
        "sso": 0.6,
        "guardduty": 0.6,
        "securityhub": 0.6,
        "config": 0.8,
        "access-analyzer": 0.5,
        "states": 1,
        "events": 1,
        "elasticache": 1,
        "es": 0.6,
        "sagemaker": 0.8,
        "cloudfront": 0.5,
        "acm": 0.5,
        "wafv2": 0.4,
        "backup": 0.3,
        "xray": 0.6,
        "cognito-idp": 0.4,
        "codebuild": 0.8,
        "kinesis": 0.4,
        "redshift": 0.4,
        "ram": 0.2,
        "lakeformation": 0.3,
        "appconfig": 0.3,
        "ses": 0.2,
        "firehose": 0.2,
        "elasticmapreduce": 0.3,
    },
    "cli": {
        "s3": 24,
        "sts": 8,
        "ec2": 12,
        "ecr": 6,
        "eks": 5,
        "logs": 8,
        "ssm": 6,
        "secretsmanager": 4,
        "lambda": 5,
        "ecs": 5,
        "dynamodb": 4,
        "cloudformation": 4,
        "iam": 4,
        "kms": 3,
        "rds": 2,
        "athena": 3,
        "glue": 2,
        "sqs": 2,
        "monitoring": 2,
        "route53": 1,
        "sns": 0.5,
        "states": 1,
        "codebuild": 1,
        "apigateway": 0.5,
        "elasticache": 0.5,
        "sagemaker": 0.5,
    },
}


def parse_names(text: str) -> List[Tuple[str, float]]:
    """Turn `"GetObject:40 PutObject:22 Tail1 Tail2"` into `[(name, weight), ...]`."""
    out = []  # type: List[Tuple[str, float]]
    tail = 0.3
    for token in text.split():
        if ":" in token:
            name, weight = token.split(":", 1)
            out.append((name, float(weight)))
        else:
            out.append((token, tail))
            tail *= 0.93
    return out


def catalog() -> Dict[str, Tuple[str, List[Tuple[str, float]]]]:
    """`service key -> (event source, [(event name, weight), ...])`."""
    return dict((key, (source, parse_names(names))) for key, (source, names) in CATALOG.items())
