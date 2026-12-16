use super::*;
use serde::Serialize;

#[derive(Serialize)]
struct Registration<'a> {
    #[serde(flatten)]
    client: &'a OAuthClientRecord,
    // An intervening disable/re-enable must invalidate even identical metadata.
    revision: [u8; 16],
}

impl DirectoryService {
    pub fn upsert_client(
        &self,
        client: OAuthClientRecord,
        raw_secret: Option<&str>,
    ) -> Result<OAuthClientRecord> {
        if raw_secret.is_some_and(|s| s.trim().is_empty()) {
            return Err(Error::InvalidArgument("empty client secret".into()));
        }
        self.upsert_client_with_hash(client, raw_secret.map(hash_password).transpose()?)
    }

    pub(crate) fn upsert_client_with_hash(
        &self,
        mut client: OAuthClientRecord,
        client_secret_hash: Option<String>,
    ) -> Result<OAuthClientRecord> {
        validate_principal_tags(&client.principal_tags)?;
        let pk = format!("{PK_CLIENT_PREFIX}{}#{}", client.tenant, client.client_id);
        let previous = self.client_snapshot(&client.tenant, &client.client_id)?;
        if previous
            .as_ref()
            .is_some_and(|(old, _)| old.confidential != client.confidential)
        {
            return Err(Error::InvalidArgument(
                "client confidentiality is immutable".into(),
            ));
        }
        let condition =
            auth::scim::user_row_condition(previous.as_ref().map(|(_, raw)| raw.as_str()));
        // Never trust a caller's copy of the verifier, even on internal updates.
        client.client_secret_hash =
            client_secret_hash.or_else(|| previous.and_then(|(old, _)| old.client_secret_hash));
        if client.confidential
            && client
                .client_secret_hash
                .as_deref()
                .is_none_or(str::is_empty)
        {
            return Err(Error::InvalidArgument(
                "confidential client requires a secret".into(),
            ));
        }
        let mut revision = [0; 16];
        getrandom::fill(&mut revision).map_err(|_| Error::backend_message("CSPRNG failure"))?;
        self.ensure_lookup_index_ready()?;
        self.store.put_json_if(
            self.store.ids.idp_directory,
            &pk,
            SK_META,
            &Registration {
                client: &client,
                revision,
            },
            condition,
            |item| {
                item.insert(
                    "gsi_client_id_pk".into(),
                    AttributeValue::S(format!("{}#{}", client.tenant, client.client_id)),
                );
            },
        )?;
        Ok(client)
    }

    fn client_snapshot(
        &self,
        tenant: &str,
        client_id: &str,
    ) -> Result<Option<(OAuthClientRecord, String)>> {
        let pk = format!("{PK_CLIENT_PREFIX}{tenant}#{client_id}");
        let row = self.store.get_json_with_raw::<OAuthClientRecord>(
            self.store.ids.idp_directory,
            &pk,
            SK_META,
        )?;
        if row
            .as_ref()
            .is_some_and(|(c, _)| c.tenant != tenant || c.client_id != client_id)
        {
            return Err(Error::Unauthorized);
        }
        Ok(row)
    }

    pub fn get_client(&self, tenant: &str, client_id: &str) -> Result<Option<OAuthClientRecord>> {
        Ok(self.client_snapshot(tenant, client_id)?.map(|(c, _)| c))
    }

    pub(in crate::idp) fn enabled_client(
        &self,
        tenant: &str,
        client_id: &str,
    ) -> Result<(OAuthClientRecord, TransactWriteAction)> {
        let (client, raw) = self
            .client_snapshot(tenant, client_id)?
            .filter(|(c, _)| c.enabled)
            .ok_or(Error::Unauthorized)?;
        let pk = format!("{PK_CLIENT_PREFIX}{tenant}#{client_id}");
        Ok((client, check_row(self.store.ids.idp_directory, pk, &raw)))
    }
}
