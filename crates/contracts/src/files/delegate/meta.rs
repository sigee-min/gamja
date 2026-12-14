/// Delegate [`crate::files::ports::FilesNamespaceReadPort`] methods.
#[macro_export]
macro_rules! delegate_files_namespace_read_port {
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_namespace_read_port!(@emit $this, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $method);)+
    };
    ($this:ident => try $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_namespace_read_port!(@emit $this, target, {
            let target_owned = ($target)?;
            let target = &target_owned;
        }, $method);)+
    };
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_namespace_read_port!(@emit $this, target, {
            let target = &($inner);
        }, $method);)+
    };

    (@emit $this:ident, $target:ident, { $($prep:tt)* }, all) => {
        $crate::delegate_files_namespace_read_port!(@emit $this, $target, { $($prep)* }, export_info);
        $crate::delegate_files_namespace_read_port!(@emit $this, $target, { $($prep)* }, getattr);
        $crate::delegate_files_namespace_read_port!(@emit $this, $target, { $($prep)* }, lookup);
        $crate::delegate_files_namespace_read_port!(@emit $this, $target, { $($prep)* }, parent);
        $crate::delegate_files_namespace_read_port!(@emit $this, $target, { $($prep)* }, readdir);
        $crate::delegate_files_namespace_read_port!(@emit $this, $target, { $($prep)* }, readdir_plus);
        $crate::delegate_files_namespace_read_port!(@emit $this, $target, { $($prep)* }, readdir_names);
        $crate::delegate_files_namespace_read_port!(@emit $this, $target, { $($prep)* }, readlink);
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, export_info) => {
        fn export_info(&$this) -> $crate::files::FilesResult<$crate::files::FilesExportInfo> {
            $($prep)*
            $crate::files::ports::FilesNamespaceReadPort::export_info($target)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, getattr) => {
        fn getattr(&$this, inode: u64) -> $crate::files::FilesResult<$crate::files::FileAttributes> {
            $($prep)*
            $crate::files::ports::FilesNamespaceReadPort::getattr($target, inode)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, lookup) => {
        fn lookup(&$this, directory: u64, name: &str) -> $crate::files::FilesResult<u64> {
            $($prep)*
            $crate::files::ports::FilesNamespaceReadPort::lookup($target, directory, name)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, parent) => {
        fn parent(&$this, inode: u64) -> $crate::files::FilesResult<u64> {
            $($prep)*
            $crate::files::ports::FilesNamespaceReadPort::parent($target, inode)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, readdir) => {
        fn readdir(
            &$this,
            directory: u64,
            after_cookie: u64,
            limit: usize,
        ) -> $crate::files::FilesResult<$crate::files::DirPage> {
            $($prep)*
            $crate::files::ports::FilesNamespaceReadPort::readdir($target, directory, after_cookie, limit)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, readdir_plus) => {
        fn readdir_plus(
            &$this,
            directory: u64,
            after_cookie: u64,
            limit: usize,
        ) -> $crate::files::FilesResult<$crate::files::DirPage> {
            $($prep)*
            $crate::files::ports::FilesNamespaceReadPort::readdir_plus($target, directory, after_cookie, limit)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, readdir_names) => {
        fn readdir_names(
            &$this,
            directory: u64,
            after_name: ::core::option::Option<&str>,
            limit: usize,
        ) -> $crate::files::FilesResult<$crate::files::NameDirPage> {
            $($prep)*
            $crate::files::ports::FilesNamespaceReadPort::readdir_names($target, directory, after_name, limit)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, readlink) => {
        fn readlink(&$this, inode: u64) -> $crate::files::FilesResult<::std::string::String> {
            $($prep)*
            $crate::files::ports::FilesNamespaceReadPort::readlink($target, inode)
        }
    };
}

/// Delegate [`crate::files::ports::FilesNamespaceWritePort`] methods.
#[macro_export]
macro_rules! delegate_files_namespace_write_port {
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_namespace_write_port!(@emit $this, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $method);)+
    };
    ($this:ident => try $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_namespace_write_port!(@emit $this, target, {
            let target_owned = ($target)?;
            let target = &target_owned;
        }, $method);)+
    };
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_namespace_write_port!(@emit $this, target, {
            let target = &($inner);
        }, $method);)+
    };

    (@emit $this:ident, $target:ident, { $($prep:tt)* }, all) => {
        $crate::delegate_files_namespace_write_port!(@emit $this, $target, { $($prep)* }, create);
        $crate::delegate_files_namespace_write_port!(@emit $this, $target, { $($prep)* }, remove);
        $crate::delegate_files_namespace_write_port!(@emit $this, $target, { $($prep)* }, remove_checked);
        $crate::delegate_files_namespace_write_port!(@emit $this, $target, { $($prep)* }, rename);
        $crate::delegate_files_namespace_write_port!(@emit $this, $target, { $($prep)* }, rename_checked);
        $crate::delegate_files_namespace_write_port!(@emit $this, $target, { $($prep)* }, setattr);
        $crate::delegate_files_namespace_write_port!(@emit $this, $target, { $($prep)* }, link);
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, create) => {
        fn create(
            &$this,
            directory: u64,
            name: &str,
            kind: $crate::files::FileKind,
            attributes: &$crate::files::FileSetAttributes,
            exclusive_verifier: ::core::option::Option<[u8; 8]>,
        ) -> $crate::files::FilesResult<u64> {
            $($prep)*
            $crate::files::ports::FilesNamespaceWritePort::create($target, directory, name, kind, attributes, exclusive_verifier)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, remove) => {
        fn remove(&$this, directory: u64, name: &str) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::files::ports::FilesNamespaceWritePort::remove($target, directory, name)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, remove_checked) => {
        fn remove_checked(
            &$this,
            directory: u64,
            name: &str,
            condition: $crate::files::EntryCondition,
        ) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::files::ports::FilesNamespaceWritePort::remove_checked($target, directory, name, condition)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, rename) => {
        fn rename(
            &$this,
            source_directory: u64,
            source: &str,
            target_directory: u64,
            target: &str,
        ) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::files::ports::FilesNamespaceWritePort::rename($target, source_directory, source, target_directory, target)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, rename_checked) => {
        fn rename_checked(
            &$this,
            source_directory: u64,
            source: &str,
            target_directory: u64,
            target: &str,
            source_condition: $crate::files::EntryCondition,
            target_condition: $crate::files::EntryCondition,
        ) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::files::ports::FilesNamespaceWritePort::rename_checked(
                $target,
                source_directory,
                source,
                target_directory,
                target,
                source_condition,
                target_condition,
            )
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, setattr) => {
        fn setattr(
            &$this,
            inode: u64,
            attributes: &$crate::files::FileSetAttributes,
        ) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::files::ports::FilesNamespaceWritePort::setattr($target, inode, attributes)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, link) => {
        fn link(&$this, inode: u64, directory: u64, name: &str) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::files::ports::FilesNamespaceWritePort::link($target, inode, directory, name)
        }
    };
}

/// Delegate [`crate::files::ports::FilesHandlePort`] methods.
#[macro_export]
macro_rules! delegate_files_handle_port {
    ($this:ident => guard $guard:expr => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_handle_port!(@emit $this, target, {
            let _ = ($guard)?;
            let target = &($inner);
        }, $method);)+
    };
    ($this:ident => try $target:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_handle_port!(@emit $this, target, {
            let target_owned = ($target)?;
            let target = &target_owned;
        }, $method);)+
    };
    ($this:ident => $inner:expr; $($method:ident),+ $(,)?) => {
        $($crate::delegate_files_handle_port!(@emit $this, target, {
            let target = &($inner);
        }, $method);)+
    };

    (@emit $this:ident, $target:ident, { $($prep:tt)* }, all) => {
        $crate::delegate_files_handle_port!(@emit $this, $target, { $($prep)* }, open);
        $crate::delegate_files_handle_port!(@emit $this, $target, { $($prep)* }, close);
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, open) => {
        fn open(&$this, inode: u64) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::files::ports::FilesHandlePort::open($target, inode)
        }
    };
    (@emit $this:ident, $target:ident, { $($prep:tt)* }, close) => {
        fn close(&$this, inode: u64) -> $crate::files::FilesResult<()> {
            $($prep)*
            $crate::files::ports::FilesHandlePort::close($target, inode)
        }
    };
}
