//! Declarative delegation macros for [`crate::ObjectService`], [`crate::ObjectCloning`],
//! [`crate::ObjectPublication`], and [`crate::frames::VerifiedFrameSource`] decorators.
//!
//! Filesystem decorators use the capability macros in [`crate::files`].
//!
//! Decorators invoke these macros inside their trait `impl` blocks to generate pass-through,
//! condition-gated, dataset-routed, guarded, or lease-scoped forwarding methods while keeping
//! custom intercepted methods as normal Rust code.

#[doc(hidden)]
pub mod __private {
    pub use model::{
        DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, PutOutcome,
        Result,
    };
    pub use std::{
        io::{Read, Write},
        sync::{Arc, atomic::AtomicBool},
    };
}

/// Generates [`crate::ObjectService`] delegation methods inside an `impl ObjectService` block.
///
/// # Supported forms
///
/// 1. **Always-self capability exposure** (`shard`, `cloning`, `publication`, `verified_frames`):
///    `delegate_object_service!(self => always_self; verified_frames, publication)`
/// 2. **Predicate-gated optional capability delegation** (`shard`, `cloning`,
///    `verified_frames`, `publication`, `prepare_put`):
///    `delegate_object_service!(self => when pred => self.inner; shard, cloning, ...)`
/// 3. **Key-predicated optional capability delegation** (`verified_frames`, `prepare_put`):
///    `delegate_object_service!(self, key => when pred(key) => self.inner; verified_frames, prepare_put)`
/// 4. **Pre-checked / guarded delegation** (runs `$guard: Result<_>` before forwarding):
///    `delegate_object_service!(self => guard self.check() => self.inner; ...)`
///    `delegate_object_service!(self, dataset => guard self.check(dataset) => self.inner; ...)`
/// 5. **Direct delegation** (`all`, any `ObjectService` method name, or
///    `cloning_as_self` / `publication_as_self` / `verified_frames_as_self`):
///    `delegate_object_service!(self => self.inner; shard, open_read, head_object, ...)`
/// 6. **Scoped fallible routing** (`enter` returns `Result<(Guard, Target)>` keeping `Guard`
///    alive for the duration of the inner call; optional `check` runs after entering):
///    `delegate_object_service!(self, dataset => enter self.enter_route(dataset); ...)`
///    `delegate_object_service!(self, dataset, key => enter self.enter_route(dataset), check self.check_key(dataset, key); ...)`
/// 7. **Dataset-routed delegation** (routes by `DatasetId`):
///    `delegate_object_service!(self, dataset => self.route(dataset); open_read, head_object, ...)`
#[macro_export]
macro_rules! delegate_object_service {
    // 1. Always-self optional capability exposure
    ($this:ident => always_self; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_service!(@always_self $this, $method);)+
    };

    // 2. Predicate-gated optional capability delegation
    ($this:ident => when $cond:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_service!(@when $this, $cond, $inner, $method);)+
    };

    // 3. Key-predicated optional capability delegation
    ($this:ident, $key:ident => when $cond:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_service!(@when_key $this, $key, $cond, $inner, $method);)+
    };

    // 4a. Pre-checked / guarded delegation (dataset-independent)
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_service!(@guard $this, _dataset, $guard, $inner, $method);)+
    };

    // 4b. Pre-checked / guarded delegation (dataset-dependent)
    ($this:ident, $dataset:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_service!(@guard $this, $dataset, $guard, $inner, $method);)+
    };

    // 5. Direct delegation
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_service!(@direct $this, $inner, $method);)+
    };

    // 6a. Scoped fallible route
    ($this:ident, $dataset:ident => enter $enter:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_service!(@emit_op $this, $dataset, key, target, {
            let (_guard, target) = ($enter)?;
        }, $method);)+
    };

    // 6b. Scoped fallible route + key check
    ($this:ident, $dataset:ident, $key:ident => enter $enter:expr, check $check:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_service!(@emit_op $this, $dataset, $key, target, {
            let (_guard, target) = ($enter)?;
            let _ = ($check)?;
        }, $method);)+
    };

    // 7. Dataset-routed delegation
    ($this:ident, $dataset:ident => $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_object_service!(@routed $this, $dataset, $target, $method);)+
    };

    // --- Always-self optional capabilities ---
    (@always_self $this:ident, shard) => {
        fn shard(&$this) -> ::core::option::Option<&dyn $crate::shard::ShardService> {
            ::core::option::Option::Some($this)
        }
    };
    (@always_self $this:ident, verified_frames) => {
        fn verified_frames(
            &$this,
            _object: &$crate::delegate::__private::ObjectInfo,
        ) -> ::core::option::Option<&dyn $crate::frames::VerifiedFrameSource> {
            ::core::option::Option::Some($this)
        }
    };
    (@always_self $this:ident, cloning) => {
        fn cloning(&$this) -> ::core::option::Option<&dyn $crate::ObjectCloning> {
            ::core::option::Option::Some($this)
        }
    };
    (@always_self $this:ident, publication) => {
        fn publication(&$this) -> ::core::option::Option<&dyn $crate::ObjectPublication> {
            ::core::option::Option::Some($this)
        }
    };

    // --- Direct dispatch ---
    (@direct $this:ident, $inner:expr, all) => {
        $crate::delegate_object_service!(
            $this => $inner;
            shard, open_read, verified_frames, cloning, publication, prepare_put,
            head_object, put_object, put_object_bytes, put_verified_buffered,
            get_range, delete_object, list_objects, rename_object,
        );
    };
    (@direct $this:ident, $inner:expr, shard) => {
        fn shard(&$this) -> ::core::option::Option<&dyn $crate::shard::ShardService> {
            ($inner).shard()
        }
    };
    (@direct $this:ident, $inner:expr, open_read) => {
        fn open_read(
            &$this,
            dataset: $crate::delegate::__private::DatasetId,
            key: &str,
        ) -> ::core::option::Option<$crate::delegate::__private::Result<$crate::shard::ReadReply>> {
            ($inner).open_read(dataset, key)
        }
    };
    (@direct $this:ident, $inner:expr, verified_frames) => {
        fn verified_frames(
            &$this,
            object: &$crate::delegate::__private::ObjectInfo,
        ) -> ::core::option::Option<&dyn $crate::frames::VerifiedFrameSource> {
            ($inner).verified_frames(object)
        }
    };
    (@direct $this:ident, $inner:expr, verified_frames_as_self) => {
        fn verified_frames(
            &$this,
            object: &$crate::delegate::__private::ObjectInfo,
        ) -> ::core::option::Option<&dyn $crate::frames::VerifiedFrameSource> {
            ($inner)
                .verified_frames(object)
                .map(|_| $this as &dyn $crate::frames::VerifiedFrameSource)
        }
    };
    (@direct $this:ident, $inner:expr, cloning) => {
        fn cloning(&$this) -> ::core::option::Option<&dyn $crate::ObjectCloning> {
            ($inner).cloning()
        }
    };
    (@direct $this:ident, $inner:expr, cloning_as_self) => {
        fn cloning(&$this) -> ::core::option::Option<&dyn $crate::ObjectCloning> {
            ($inner)
                .cloning()
                .map(|_| $this as &dyn $crate::ObjectCloning)
        }
    };
    (@direct $this:ident, $inner:expr, publication) => {
        fn publication(&$this) -> ::core::option::Option<&dyn $crate::ObjectPublication> {
            ($inner).publication()
        }
    };
    (@direct $this:ident, $inner:expr, publication_as_self) => {
        fn publication(&$this) -> ::core::option::Option<&dyn $crate::ObjectPublication> {
            ($inner)
                .publication()
                .map(|_| $this as &dyn $crate::ObjectPublication)
        }
    };
    (@direct $this:ident, $inner:expr, $op:ident) => {
        $crate::delegate_object_service!(@emit_op $this, dataset, key, target, {
            let target = &($inner);
        }, $op);
    };

    // --- Predicate-gated optional capabilities ---
    (@when $this:ident, $cond:expr, $inner:expr, shard) => {
        fn shard(&$this) -> ::core::option::Option<&dyn $crate::shard::ShardService> {
            if $cond { ($inner).shard() } else { ::core::option::Option::None }
        }
    };
    (@when $this:ident, $cond:expr, $inner:expr, cloning) => {
        fn cloning(&$this) -> ::core::option::Option<&dyn $crate::ObjectCloning> {
            if $cond { ($inner).cloning() } else { ::core::option::Option::None }
        }
    };
    (@when $this:ident, $cond:expr, $inner:expr, verified_frames) => {
        fn verified_frames(
            &$this,
            object: &$crate::delegate::__private::ObjectInfo,
        ) -> ::core::option::Option<&dyn $crate::frames::VerifiedFrameSource> {
            if $cond { ($inner).verified_frames(object) } else { ::core::option::Option::None }
        }
    };
    (@when $this:ident, $cond:expr, $inner:expr, publication) => {
        fn publication(&$this) -> ::core::option::Option<&dyn $crate::ObjectPublication> {
            if $cond { ($inner).publication() } else { ::core::option::Option::None }
        }
    };
    (@when $this:ident, $cond:expr, $inner:expr, prepare_put) => {
        fn prepare_put(
            $this: $crate::delegate::__private::Arc<Self>,
            dataset: $crate::delegate::__private::DatasetId,
            key: &str,
            bytes: usize,
        ) -> $crate::delegate::__private::Result<::core::option::Option<$crate::puts::PutPreparation>> {
            if $cond {
                ($inner).clone().prepare_put(dataset, key, bytes)
            } else {
                ::core::result::Result::Ok(::core::option::Option::None)
            }
        }
    };

    // --- Key-predicated optional capabilities ---
    (@when_key $this:ident, $key:ident, $cond:expr, $inner:expr, verified_frames) => {
        fn verified_frames(
            &$this,
            object: &$crate::delegate::__private::ObjectInfo,
        ) -> ::core::option::Option<&dyn $crate::frames::VerifiedFrameSource> {
            let $key: &str = object.key.as_str();
            if $cond {
                ($inner).verified_frames(object)
            } else {
                ::core::option::Option::None
            }
        }
    };
    (@when_key $this:ident, $key:ident, $cond:expr, $inner:expr, prepare_put) => {
        fn prepare_put(
            $this: $crate::delegate::__private::Arc<Self>,
            dataset: $crate::delegate::__private::DatasetId,
            $key: &str,
            bytes: usize,
        ) -> $crate::delegate::__private::Result<::core::option::Option<$crate::puts::PutPreparation>> {
            if $cond {
                ($inner).clone().prepare_put(dataset, $key, bytes)
            } else {
                ::core::result::Result::Ok(::core::option::Option::None)
            }
        }
    };

    // --- Dataset-routed dispatch ---
    (@routed $this:ident, $dataset:ident, $target:expr, open_read) => {
        fn open_read(
            &$this,
            $dataset: $crate::delegate::__private::DatasetId,
            key: &str,
        ) -> ::core::option::Option<$crate::delegate::__private::Result<$crate::shard::ReadReply>> {
            ($target).open_read($dataset, key)
        }
    };
    (@routed $this:ident, $dataset:ident, $target:expr, $op:ident) => {
        $crate::delegate_object_service!(@emit_op $this, $dataset, key, target, {
            let target = $target;
        }, $op);
    };

    // --- Guarded dispatch ---
    (@guard $this:ident, $dataset:ident, $guard:expr, $inner:expr, open_read) => {
        fn open_read(
            &$this,
            $dataset: $crate::delegate::__private::DatasetId,
            key: &str,
        ) -> ::core::option::Option<$crate::delegate::__private::Result<$crate::shard::ReadReply>> {
            if let ::core::result::Result::Err(err) = ($guard) {
                return ::core::option::Option::Some(::core::result::Result::Err(err));
            }
            ($inner).open_read($dataset, key)
        }
    };
    (@guard $this:ident, $dataset:ident, $guard:expr, $inner:expr, verified_frames_as_self) => {
        fn verified_frames(
            &$this,
            object: &$crate::delegate::__private::ObjectInfo,
        ) -> ::core::option::Option<&dyn $crate::frames::VerifiedFrameSource> {
            let $dataset = object.dataset_id;
            let _ = $dataset;
            ($guard).ok()?;
            ($inner)
                .verified_frames(object)
                .map(|_| $this as &dyn $crate::frames::VerifiedFrameSource)
        }
    };
    (@guard $this:ident, $dataset:ident, $guard:expr, $inner:expr, $op:ident) => {
        $crate::delegate_object_service!(@emit_op $this, $dataset, key, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $op);
    };

    // --- Shared Result-returning operation emitters ---
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, prepare_put) => {
        fn prepare_put(
            $this: $crate::delegate::__private::Arc<Self>,
            $dataset: $crate::delegate::__private::DatasetId,
            $key: &str,
            bytes: usize,
        ) -> $crate::delegate::__private::Result<::core::option::Option<$crate::puts::PutPreparation>> {
            $($prep)*
            $target.clone().prepare_put($dataset, $key, bytes)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, head_object) => {
        fn head_object(
            &$this,
            $dataset: $crate::delegate::__private::DatasetId,
            $key: &str,
        ) -> $crate::delegate::__private::Result<$crate::delegate::__private::ObjectInfo> {
            $($prep)*
            $target.head_object($dataset, $key)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, put_object) => {
        fn put_object(
            &$this,
            $dataset: $crate::delegate::__private::DatasetId,
            $key: &str,
            input: &mut dyn $crate::delegate::__private::Read,
            condition: $crate::delegate::__private::ObjectCondition,
            application_metadata: &[u8],
        ) -> $crate::delegate::__private::Result<$crate::delegate::__private::PutOutcome> {
            $($prep)*
            $target.put_object($dataset, $key, input, condition, application_metadata)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, put_object_bytes) => {
        fn put_object_bytes(
            &$this,
            $dataset: $crate::delegate::__private::DatasetId,
            $key: &str,
            input: &[u8],
            condition: $crate::delegate::__private::ObjectCondition,
            application_metadata: &[u8],
        ) -> $crate::delegate::__private::Result<$crate::delegate::__private::PutOutcome> {
            $($prep)*
            $target.put_object_bytes($dataset, $key, input, condition, application_metadata)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, put_verified_buffered) => {
        fn put_verified_buffered(
            &$this,
            $dataset: $crate::delegate::__private::DatasetId,
            $key: &str,
            input: $crate::puts::VerifiedBufferedPut,
            condition: $crate::delegate::__private::ObjectCondition,
            application_metadata: &[u8],
        ) -> $crate::delegate::__private::Result<$crate::delegate::__private::PutOutcome> {
            $($prep)*
            $target.put_verified_buffered($dataset, $key, input, condition, application_metadata)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, get_range) => {
        fn get_range(
            &$this,
            object: &$crate::delegate::__private::ObjectInfo,
            offset: u64,
            length: u64,
            output: &mut dyn $crate::delegate::__private::Write,
        ) -> $crate::delegate::__private::Result<()> {
            let $dataset = object.dataset_id;
            let _ = $dataset;
            $($prep)*
            $target.get_range(object, offset, length, output)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, delete_object) => {
        fn delete_object(
            &$this,
            $dataset: $crate::delegate::__private::DatasetId,
            $key: &str,
            condition: $crate::delegate::__private::ObjectCondition,
        ) -> $crate::delegate::__private::Result<()> {
            $($prep)*
            $target.delete_object($dataset, $key, condition)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, list_objects) => {
        fn list_objects(
            &$this,
            $dataset: $crate::delegate::__private::DatasetId,
            prefix: &str,
            after: ::core::option::Option<&str>,
            limit: usize,
        ) -> $crate::delegate::__private::Result<$crate::delegate::__private::ObjectPage> {
            $($prep)*
            $target.list_objects($dataset, prefix, after, limit)
        }
    };
    (@emit_op $this:ident, $dataset:ident, $key:ident, $target:ident, { $($prep:tt)* }, rename_object) => {
        fn rename_object(
            &$this,
            $dataset: $crate::delegate::__private::DatasetId,
            source: &str,
            destination: &str,
        ) -> $crate::delegate::__private::Result<()> {
            $($prep)*
            $target.rename_object($dataset, source, destination)
        }
    };
}

#[macro_use]
mod ext;

#[cfg(test)]
mod tests;
