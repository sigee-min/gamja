//! Read-only operations shared by the object and table catalog handlers.
use dashboard::data_source::*;
use serde::Deserialize;
use serde_json::{Value as Json, json};

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    Containers,
    Collections {
        container: String,
    },
    Page {
        request: PageRequest,
        partition: Option<String>,
    },
    Item {
        collection: Collection,
        key: ItemKey,
    },
}

impl Request {
    pub(crate) async fn execute(self, source: &dyn DataSource) -> Result<Json, DataSourceError> {
        Ok(match self {
            Self::Containers => json!({"containers":source.list_containers().await?}),
            Self::Collections { container } => {
                json!({"collections":source.list_collections(&container).await?})
            }
            Self::Page { request, .. } => json!(source.page(&request).await?),
            Self::Item { collection, key } => {
                json!({"item":source.get_item(&collection,&key).await?})
            }
        })
    }
}

pub(crate) fn container(name: String, kind: &str) -> Container {
    Container {
        id: name.clone(),
        name,
        kind: kind.into(),
        parent_id: None,
        metadata: Default::default(),
    }
}

pub(crate) fn collection(parent: &str, name: &str, kind: &str) -> Collection {
    Collection {
        id: name.into(),
        container_id: parent.into(),
        name: name.into(),
        kind: kind.into(),
        namespace: None,
    }
}

pub(crate) fn schema(collection: &Collection, columns: &[(&str, &str, bool)]) -> CollectionSchema {
    let fields = columns
        .iter()
        .enumerate()
        .map(|(i, &(name, ty, is_key))| FieldSpec {
            name: name.into(),
            data_type: ty.into(),
            nullable: !is_key,
            is_key,
            ordinal: i as u32,
        })
        .collect();
    CollectionSchema {
        collection: collection.clone(),
        fields,
        key_fields: columns
            .iter()
            .filter(|c| c.2)
            .map(|c| c.0.to_owned())
            .collect(),
        paging_supported: true,
        notice: None,
    }
}

pub(crate) fn source_error(e: model::Error) -> DataSourceError {
    match e {
        model::Error::Unauthorized => DataSourceError::AccessDenied {
            message: "Access denied".into(),
            request_id: None,
        },
        model::Error::NotFound => DataSourceError::NotFound("Resource not found".into()),
        model::Error::InvalidArgument(msg) => DataSourceError::InvalidArgument(msg.into()),
        _ => DataSourceError::Backend {
            message: "Browser request failed".into(),
            request_id: None,
        },
    }
}
