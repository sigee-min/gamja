/// Delegate [`crate::files::ports::FilesReadIoPort`] methods.
#[macro_export]
macro_rules! delegate_files_read_io_port {
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_read_io_port!(@emit $this, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $method);)+
    };
    ($this:ident => try $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_read_io_port!(@emit $this, target, {
            let target_owned = ($target)?;
            let target = &target_owned;
        }, $method);)+
    };
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_read_io_port!(@emit $this, target, {
            let target = &($inner);
        }, $method);)+
    };

    (@emit $this:ident, $target:ident, { $($prep:tt)* }, all) => {
        $crate::delegate_files_read_io_port!(@emit $this, $target, { $($prep)* }, read);
        $crate::delegate_files_read_io_port!(@emit $this, $target, { $($prep)* }, read_version);
        $crate::delegate_files_read_io_port!(@emit $this, $target, { $($prep)* }, read_stream);
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, read) => {
        fn read(&$this, inode: u64, offset: u64, output: &mut [u8]) -> $crate::files::FilesResult<usize> {
            $($prep)*
            $crate::files::ports::FilesReadIoPort::read($target, inode, offset, output)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, read_version) => {
        fn read_version(
            &$this,
            inode: u64,
            generation: u64,
            change: u64,
            offset: u64,
            output: &mut [u8],
        ) -> $crate::files::FilesResult<usize> {
            $($prep)*
            $crate::files::ports::FilesReadIoPort::read_version($target, inode, generation, change, offset, output)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, read_stream) => {
        fn read_stream(
            &$this,
            inode: u64,
            version: ::core::option::Option<(u64, u64)>,
            offset: u64,
            length: u64,
            output: &mut dyn ::std::io::Write,
        ) -> $crate::files::FilesResult<u64> {
            $($prep)*
            $crate::files::ports::FilesReadIoPort::read_stream($target, inode, version, offset, length, output)
        }
    };
}

/// Delegate [`crate::files::ports::FilesWriteIoPort`] methods.
#[macro_export]
macro_rules! delegate_files_write_io_port {
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_write_io_port!(@emit $this, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, {
            let _ = ($guard).map_err(|error| $crate::files::WriteGroupError::Failed { error })?;
            let target = &($inner);
        }, $method);)+
    };
    ($this:ident => try $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_write_io_port!(@emit $this, target, {
            let target_owned = ($target)?;
            let target = &target_owned;
        }, {
            let target_owned =
                ($target).map_err(|error| $crate::files::WriteGroupError::Failed { error })?;
            let target = &target_owned;
        }, $method);)+
    };
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_write_io_port!(@emit $this, target, {
            let target = &($inner);
        }, {
            let target = &($inner);
        }, $method);)+
    };

    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, all) => {
        $crate::delegate_files_write_io_port!(@emit $this, $target, { $($prep)* }, { $($wg_prep)* }, commit);
        $crate::delegate_files_write_io_port!(@emit $this, $target, { $($prep)* }, { $($wg_prep)* }, write);
        $crate::delegate_files_write_io_port!(@emit $this, $target, { $($prep)* }, { $($wg_prep)* }, write_checked);
        $crate::delegate_files_write_io_port!(@emit $this, $target, { $($prep)* }, { $($wg_prep)* }, replace_file);
        $crate::delegate_files_write_io_port!(@emit $this, $target, { $($prep)* }, { $($wg_prep)* }, write_group);
        $crate::delegate_files_write_io_port!(@emit $this, $target, { $($prep)* }, { $($wg_prep)* }, write_group_slices);
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, commit) => {
        fn commit(&$this, inode: u64, offset: u64, count: u32) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::files::ports::FilesWriteIoPort::commit($target, inode, offset, count)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, write) => {
        fn write(&$this, inode: u64, offset: u64, input: &[u8]) -> $crate::files::FilesResult<usize> {
            $($prep)*
            $crate::files::ports::FilesWriteIoPort::write($target, inode, offset, input)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, write_checked) => {
        fn write_checked(
            &$this,
            inode: u64,
            generation: u64,
            change: u64,
            offset: u64,
            input: &[u8],
        ) -> $crate::files::FilesResult<usize> {
            $($prep)*
            $crate::files::ports::FilesWriteIoPort::write_checked($target, inode, generation, change, offset, input)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, replace_file) => {
        fn replace_file(
            &$this,
            parent: u64,
            name: &str,
            condition: $crate::files::EntryCondition,
            application_metadata: &[u8],
            properties: ::core::option::Option<&[$crate::FileProperty]>,
            input: &mut dyn ::std::io::Read,
        ) -> $crate::files::FilesResult<$crate::files::FileAttributes> {
            $($prep)*
            $crate::files::ports::FilesWriteIoPort::replace_file(
                $target,
                parent,
                name,
                condition,
                application_metadata,
                properties,
                input,
            )
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, write_group) => {
        fn write_group(
            &$this,
            ops: &[$crate::files::WriteOp],
        ) -> ::core::result::Result<::std::vec::Vec<usize>, $crate::files::WriteGroupError> {
            $($wg_prep)*
            $crate::files::ports::FilesWriteIoPort::write_group($target, ops)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, { $($wg_prep:tt)* }, write_group_slices) => {
        fn write_group_slices(
            &$this,
            ops: &[$crate::files::WriteSlice<'_>],
        ) -> ::core::result::Result<::std::vec::Vec<usize>, $crate::files::WriteGroupError> {
            $($wg_prep)*
            $crate::files::ports::FilesWriteIoPort::write_group_slices($target, ops)
        }
    };
}

/// Generates [`crate::files::FilesPropertyPort`] delegation methods inside an `impl FilesPropertyPort` block.
#[macro_export]
macro_rules! delegate_files_property_port {
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_property_port!(@emit $this, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $method);)+
    };
    ($this:ident => try $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_property_port!(@emit $this, target, {
            let target_owned = ($target)?;
            let target = &target_owned;
        }, $method);)+
    };
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_property_port!(@emit $this, target, {
            let target = &($inner);
        }, $method);)+
    };

    (@emit $this:ident, $target:ident, { $($prep:tt)* }, all) => {
        $crate::delegate_files_property_port!(@emit $this, $target, { $($prep)* }, properties_get);
        $crate::delegate_files_property_port!(@emit $this, $target, { $($prep)* }, properties_patch);
        $crate::delegate_files_property_port!(@emit $this, $target, { $($prep)* }, metadata_for_version);
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, properties_get) => {
        fn properties_get(&$this, inode: u64) -> $crate::files::FilesResult<::std::vec::Vec<$crate::FileProperty>> {
            $($prep)*
            $crate::files::FilesPropertyPort::properties_get($target, inode)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, properties_patch) => {
        fn properties_patch(
            &$this,
            parent: u64,
            name: &str,
            condition: $crate::files::EntryCondition,
            changes: &[$crate::files::PropertyChange],
        ) -> $crate::files::FilesResult<$crate::files::FileAttributes> {
            $($prep)*
            $crate::files::FilesPropertyPort::properties_patch($target, parent, name, condition, changes)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, metadata_for_version) => {
        fn metadata_for_version(
            &$this,
            inode: u64,
            generation: u64,
            change: u64,
        ) -> $crate::files::FilesResult<(::core::option::Option<[u8; 32]>, ::std::vec::Vec<u8>)> {
            $($prep)*
            $crate::files::FilesPropertyPort::metadata_for_version($target, inode, generation, change)
        }
    };
}

/// Generates [`crate::files::FilesTreePort`] delegation methods inside an `impl FilesTreePort` block.
#[macro_export]
macro_rules! delegate_files_tree_port {
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_tree_port!(@emit $this, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $method);)+
    };
    ($this:ident => try $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_tree_port!(@emit $this, target, {
            let target_owned = ($target)?;
            let target = &target_owned;
        }, $method);)+
    };
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_tree_port!(@emit $this, target, {
            let target = &($inner);
        }, $method);)+
    };

    (@emit $this:ident, $target:ident, { $($prep:tt)* }, all) => {
        $crate::delegate_files_tree_port!(@emit $this, $target, { $($prep)* }, tree_epoch);
        $crate::delegate_files_tree_port!(@emit $this, $target, { $($prep)* }, tree_edit);
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, tree_epoch) => {
        fn tree_epoch(&$this) -> $crate::files::FilesResult<u64> {
            $($prep)*
            $crate::files::FilesTreePort::tree_epoch($target)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, tree_edit) => {
        fn tree_edit(
            &$this,
            request: &$crate::files::TreeEditRequest,
            cancel: &::std::sync::atomic::AtomicBool,
        ) -> $crate::files::FilesResult<$crate::files::FileAttributes> {
            $($prep)*
            $crate::files::FilesTreePort::tree_edit($target, request, cancel)
        }
    };
}
