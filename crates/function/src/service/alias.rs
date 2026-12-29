//! Alias operations.

use super::{COMMIT_ATTEMPTS, FunctionService, next_marker, update_in_progress};
use crate::{
    aws::{
        error::{FunctionError, FunctionResult},
        router::{ListPage, missing_member},
        types::{
            AliasConfiguration, AliasRoutingConfiguration, CreateAliasRequest, ListAliasesResponse,
            UpdateAliasRequest,
        },
        validation::{function_arn, validate_alias_name, validate_description},
    },
    ports::FunctionRuntime,
    record::{AliasRecord, VersionRef},
};

impl<R: FunctionRuntime> FunctionService<R> {
    pub(crate) async fn create_alias(
        &self,
        ns: &str,
        function_name: String,
        request: CreateAliasRequest,
    ) -> FunctionResult<AliasConfiguration> {
        reject_weighted_routing(request.routing_config.as_ref())?;
        let name = request.name.ok_or_else(|| missing_member("name"))?;
        validate_alias_name(&name)?;
        let description = request.description.unwrap_or_default();
        validate_description(&description)?;
        let record = AliasRecord {
            namespace: ns.to_owned(),
            function_name,
            name,
            target: request
                .function_version
                .ok_or_else(|| missing_member("functionVersion"))?
                .parse()?,
            description,
            revision_id: crate::new_uuid_v4()?,
        };
        self.metadata.create_alias(record.clone()).await?;
        Ok(self.alias_configuration(record))
    }

    pub(crate) async fn get_alias(
        &self,
        ns: &str,
        function_name: &str,
        alias: &str,
    ) -> FunctionResult<AliasConfiguration> {
        let record = self.load_alias(ns, function_name, alias).await?;
        Ok(self.alias_configuration(record))
    }

    pub(crate) async fn list_aliases(
        &self,
        ns: &str,
        function_name: &str,
        target: Option<VersionRef>,
        page: ListPage<String>,
    ) -> FunctionResult<ListAliasesResponse> {
        self.load(ns, function_name).await?;
        let found = self
            .metadata
            .list_aliases(
                ns,
                function_name,
                target,
                page.marker.as_deref(),
                page.max_items,
            )
            .await?;
        Ok(ListAliasesResponse {
            next_marker: next_marker(found.has_more, found.items.last(), |a| a.name.clone()),
            aliases: found
                .items
                .into_iter()
                .map(|record| self.alias_configuration(record))
                .collect(),
        })
    }

    pub(crate) async fn update_alias(
        &self,
        ns: &str,
        function_name: &str,
        alias: &str,
        request: UpdateAliasRequest,
    ) -> FunctionResult<AliasConfiguration> {
        reject_weighted_routing(request.routing_config.as_ref())?;
        if let Some(description) = &request.description {
            validate_description(description)?;
        }
        let target = request
            .function_version
            .as_deref()
            .map(str::parse::<VersionRef>)
            .transpose()?;
        for _ in 0..COMMIT_ATTEMPTS {
            let mut record = self.load_alias(ns, function_name, alias).await?;
            if let Some(expected) = &request.revision_id {
                record.check_revision(expected)?;
            }
            let current_revision =
                std::mem::replace(&mut record.revision_id, crate::new_uuid_v4()?);
            record.target = target.unwrap_or(record.target);
            if let Some(description) = &request.description {
                record.description.clone_from(description);
            }
            match self
                .metadata
                .update_alias(record.clone(), &current_revision)
                .await
            {
                Ok(()) => return Ok(self.alias_configuration(record)),
                Err(FunctionError::PreconditionFailed(_)) if request.revision_id.is_none() => {}
                Err(error) => return Err(error),
            }
        }
        Err(update_in_progress(alias))
    }

    pub(crate) async fn delete_alias(
        &self,
        ns: &str,
        function_name: &str,
        alias: &str,
    ) -> FunctionResult<()> {
        self.metadata.delete_alias(ns, function_name, alias).await
    }

    pub(super) async fn load_alias(
        &self,
        ns: &str,
        function_name: &str,
        alias: &str,
    ) -> FunctionResult<AliasRecord> {
        self.metadata
            .get_alias(ns, function_name, alias)
            .await?
            .ok_or_else(|| {
                FunctionError::ResourceNotFound(format!(
                    "Cannot find alias arn: {}",
                    function_arn(&self.region, ns, function_name, Some(&alias)).to_aws_arn()
                ))
            })
    }

    fn alias_configuration(&self, record: AliasRecord) -> AliasConfiguration {
        AliasConfiguration {
            alias_arn: function_arn(
                &self.region,
                &record.namespace,
                &record.function_name,
                Some(&record.name),
            )
            .to_aws_arn(),
            name: record.name,
            function_version: record.target.to_string(),
            description: record.description,
            revision_id: record.revision_id,
        }
    }
}

fn reject_weighted_routing(routing: Option<&AliasRoutingConfiguration>) -> FunctionResult<()> {
    if routing.is_some_and(|r| !r.additional_version_weights.is_empty()) {
        return Err(FunctionError::invalid(
            "Weighted alias routing ('RoutingConfig') is not supported",
        ));
    }
    Ok(())
}
