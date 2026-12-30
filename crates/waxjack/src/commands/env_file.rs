use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use laravel::ErrorContext;
use zeroize::Zeroizing;

/// How to go on without this command.
pub(super) const BY_HAND: &str = "To set the key yourself, run this command with `--show`. If there is an old key, \
    first put it at the front of `WAXJACK_PREVIOUS_KEYS`, because without it nothing that it encrypted can be read";

/// A `.env` file. Its lines stay as they are, except for the variables that [`set`](Self::set) writes.
pub(crate) struct EnvFile {
    /// The file itself, if `.env` is a link to it.
    path: PathBuf,
    /// What it holds, or what `.env.example` does if it doesn't exist yet.
    text: Zeroizing<String>,
    exists: bool,
}

/// Why a variable can't be written.
#[derive(Debug, thiserror::Error)]
pub(crate) enum EnvFileError {
    // The parser's own message would show the line, which can hold a secret.
    #[error("`{0}` has a line that can't be read")]
    Syntax(&'static str),
    #[error("`{1}` sets `{0}` more than once. Remove all but one of the lines")]
    Repeated(&'static str, &'static str),
    #[error(
        "`{0}` can't be changed safely in `.env`, because its value has more than one line, or because another variable \
         uses it. {BY_HAND}"
    )]
    Unclear(&'static str),
    #[error(
        "`{}` exists already. Another run is changing `.env`, or one was interrupted. If it's the second, delete that \
         file",
        .0.display()
    )]
    Busy(PathBuf),
    #[error("`.env` was changed while this command ran, so nothing was written. Run the command again")]
    Changed,
    #[error("`{}` can't be written, so nothing was changed: {source}. {BY_HAND}", path.display())]
    Write { path: PathBuf, source: std::io::Error },
    #[error(
        "the new `{}` can't get the owner and the group of the old one, so nothing was changed: {source}. Run the command \
         as a user who belongs to that group, or as root. {BY_HAND}",
        path.display()
    )]
    Owner { path: PathBuf, source: std::io::Error },
}

type Variables = Vec<(String, Zeroizing<String>)>;

impl EnvFile {
    /// Reads a file. If there is none, it will be made from the `.env.example` next to it, as by the framework's
    /// `key:generate`.
    pub(crate) fn read(link: &Path) -> laravel::Result<Self> {
        let (path, exists) = match link.canonicalize() {
            Ok(path) => (path, true),
            Err(error) if error.kind() == ErrorKind::NotFound => (target(link), false),
            Err(error) => return Err(error).context("`.env` can't be read"),
        };
        let text = if exists {
            fs::read_to_string(&path).context("`.env` can't be read")?
        } else {
            match fs::read_to_string(link.with_file_name(".env.example")) {
                Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
                text => text.context("`.env.example` can't be read")?,
            }
        };

        Ok(Self {
            path,
            text: Zeroizing::new(text),
            exists,
        })
    }

    /// Whether there is a `.env` already. If not, the application hasn't read what this file says.
    pub(crate) fn exists(&self) -> bool {
        self.exists
    }

    /// Where the text comes from.
    fn name(&self) -> &'static str {
        if self.exists { ".env" } else { ".env.example" }
    }

    /// The values of some variables, as far as the file has them.
    pub(crate) fn variables<const N: usize>(
        &self,
        names: [&'static str; N],
    ) -> Result<Vec<(String, String)>, EnvFileError> {
        let mut variables = Vec::new();
        for (name, value) in parse(&self.text).ok_or(EnvFileError::Syntax(self.name()))? {
            let Some(name) = names.into_iter().find(|wanted| *wanted == name) else {
                continue;
            };
            if variables.iter().any(|(other, _)| other == name) {
                return Err(EnvFileError::Repeated(name, self.name()));
            }
            variables.push((name.to_owned(), (*value).clone()));
        }

        Ok(variables)
    }

    /// Writes variables into the file. They need plain values, without quotes or spaces.
    ///
    /// The file is replaced in one step, so an interruption can't leave half of it.
    pub(crate) fn set(&self, changes: &[(&'static str, Zeroizing<String>)]) -> Result<(), EnvFileError> {
        let mut text = self.text.clone();
        for (name, value) in changes {
            text = with_variable(&text, name, value)?;
        }

        self.replace(&text)
    }

    fn replace(&self, text: &str) -> Result<(), EnvFileError> {
        let new = self.path.with_file_name(".env.waxjack-new");
        // Only one run at a time can make this file.
        let file = self.create(&new).map_err(|source| match source.kind() {
            ErrorKind::AlreadyExists => EnvFileError::Busy(new.clone()),
            _ => self.write_error(source),
        })?;

        let replaced = self
            .fill(file, text)
            .and_then(|()| fs::rename(&new, &self.path).map_err(|source| self.write_error(source)));
        if replaced.is_err() {
            // It holds the keys. If this fails too, the first error is the one to know about.
            let _ = fs::remove_file(&new);
        }

        replaced
    }

    fn write_error(&self, source: std::io::Error) -> EnvFileError {
        EnvFileError::Write {
            path: self.path.clone(),
            source,
        }
    }

    fn create(&self, path: &Path) -> std::io::Result<File> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        if self.exists {
            // Nobody else may read it before it has the permissions of the old file.
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        }

        options.open(path)
    }

    fn fill(&self, mut file: File, text: &str) -> Result<(), EnvFileError> {
        // Another run can have finished since the file was read. Its key would be lost.
        if self.is_outdated().map_err(|source| self.write_error(source))? {
            return Err(EnvFileError::Changed);
        }
        #[cfg(unix)]
        if self.exists {
            keep_owner(&file, &self.path).map_err(|source| EnvFileError::Owner {
                path: self.path.clone(),
                source,
            })?;
        }

        self.write(&mut file, text).map_err(|source| self.write_error(source))
    }

    fn write(&self, file: &mut File, text: &str) -> std::io::Result<()> {
        if self.exists {
            // A write-protected file could be replaced all the same.
            let old = OpenOptions::new().append(true).open(&self.path)?;
            file.set_permissions(old.metadata()?.permissions())?;
        }
        file.write_all(text.as_bytes())?;

        file.sync_all()
    }

    fn is_outdated(&self) -> std::io::Result<bool> {
        match fs::read_to_string(&self.path).map(Zeroizing::new) {
            Ok(text) => Ok(!self.exists || text != self.text),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(self.exists),
            Err(error) => Err(error),
        }
    }
}

/// The file that a link leads to, although it doesn't exist yet.
fn target(link: &Path) -> PathBuf {
    let mut path = link.to_owned();
    while let Ok(target) = fs::read_link(&path) {
        path = path.with_file_name("").join(target);
    }

    path
}

/// Gives the file to the owner of the old one, for example if root runs the command and another user the application.
#[cfg(unix)]
fn keep_owner(file: &File, old: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, fchown};

    let (new, old) = (file.metadata()?, fs::metadata(old)?);
    if (new.uid(), new.gid()) == (old.uid(), old.gid()) {
        return Ok(());
    }

    fchown(file, Some(old.uid()), Some(old.gid()))
}

/// The variables of a file, unless it has a line that can't be read.
fn parse(text: &str) -> Option<Variables> {
    // `dotenvy` skips a byte order mark only when it reads the file itself.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);

    dotenvy::from_read_iter(text.as_bytes())
        .map(|variable| {
            let (name, value) = variable.ok()?;
            Some((name, Zeroizing::new(value)))
        })
        .collect()
}

/// The text of a file with another value for a variable. The line keeps its place, its `export` and its comment. A
/// variable that isn't there gets a line at the end.
fn with_variable(text: &str, name: &'static str, value: &str) -> Result<Zeroizing<String>, EnvFileError> {
    let mut changed = Zeroizing::new(String::with_capacity(text.len() + name.len() + value.len() + 2));
    let mut is_set = false;
    for line in text.split_inclusive('\n') {
        match line.split_once('=') {
            Some((start, rest)) if assigns(line, name) => {
                let end = &line[line.trim_end_matches(['\r', '\n']).len()..];
                changed.push_str(start);
                changed.push('=');
                changed.push_str(value);
                if let Some(comment) = comment_in(rest.trim_end_matches(['\r', '\n'])) {
                    changed.push(' ');
                    changed.push_str(comment);
                }
                changed.push_str(end);
                is_set = true;
            }
            _ => changed.push_str(line),
        }
    }
    if !is_set {
        let end = if text.contains("\r\n") { "\r\n" } else { "\n" };
        if !changed.is_empty() && !changed.ends_with('\n') {
            changed.push_str(end);
        }
        changed.push_str(name);
        changed.push('=');
        changed.push_str(value);
        changed.push_str(end);
    }

    // A value can span lines, and one of those can look like a variable. So look at what the file says now. The parser
    // prefers the variables of the process to those of the file, and the process has the old value. So give this one
    // another name, or a variable that uses it would seem to stay the same.
    let parse = |text: &str| parse(&Zeroizing::new(text.replace(name, "WAXJACK_THAT_CHANGES")));
    let expected = parse(text).map(|mut variables| {
        match variables.iter_mut().find(|(other, _)| other == "WAXJACK_THAT_CHANGES") {
            Some((_, old)) => value.clone_into(old),
            None => variables.push(("WAXJACK_THAT_CHANGES".to_owned(), Zeroizing::new(value.to_owned()))),
        }
        variables
    });
    if expected.is_some() && parse(&changed) == expected {
        Ok(changed)
    } else {
        Err(EnvFileError::Unclear(name))
    }
}

fn assigns(line: &str, name: &str) -> bool {
    matches!(parse(line).as_deref(), Some([(other, _)]) if other == name)
}

/// The comment behind a value. A `#` inside the value or in quotes doesn't start one.
fn comment_in(value: &str) -> Option<&str> {
    let mut quote = None;
    let mut is_after_space = true;
    for (position, character) in value.char_indices() {
        match (quote, character) {
            (None, '#') if is_after_space => return Some(&value[position..]),
            (None, '"' | '\'') => quote = Some(character),
            (Some(open), _) if open == character => quote = None,
            _ => {}
        }
        is_after_space = character.is_whitespace();
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str = "WAXJACK_KEY";

    fn changed(text: &str) -> Option<String> {
        with_variable(text, NAME, "new").ok().map(|text| (*text).clone())
    }

    #[test]
    fn only_the_value_changes() {
        for (before, after) in [
            ("", "WAXJACK_KEY=new\n"),
            ("APP_NAME=Shop\n", "APP_NAME=Shop\nWAXJACK_KEY=new\n"),
            ("APP_NAME=Shop", "APP_NAME=Shop\nWAXJACK_KEY=new\n"),
            ("APP_NAME=Shop\r\n", "APP_NAME=Shop\r\nWAXJACK_KEY=new\r\n"),
            ("WAXJACK_KEY=", "WAXJACK_KEY=new"),
            ("WAXJACK_KEY=\nA=1\n", "WAXJACK_KEY=new\nA=1\n"),
            ("WAXJACK_KEY=old\r\nA=1\r\n", "WAXJACK_KEY=new\r\nA=1\r\n"),
            ("\u{feff}WAXJACK_KEY=old\n", "\u{feff}WAXJACK_KEY=new\n"),
            ("export WAXJACK_KEY=old\n", "export WAXJACK_KEY=new\n"),
            ("  WAXJACK_KEY = 'old'\n", "  WAXJACK_KEY =new\n"),
            ("WAXJACK_KEY=old # mine\n", "WAXJACK_KEY=new # mine\n"),
            ("WAXJACK_KEY=# empty\n", "WAXJACK_KEY=new # empty\n"),
            ("WAXJACK_KEY=\"a # b\"   # c # d\n", "WAXJACK_KEY=new # c # d\n"),
            ("WAXJACK_KEY=a#b\n", "WAXJACK_KEY=new\n"),
            ("WAXJACK_KEY='a\"b' # c\n", "WAXJACK_KEY=new # c\n"),
            // These are other variables.
            ("# WAXJACK_KEY=x\n", "# WAXJACK_KEY=x\nWAXJACK_KEY=new\n"),
            ("WAXJACK_KEYS=x\n", "WAXJACK_KEYS=x\nWAXJACK_KEY=new\n"),
        ] {
            assert_eq!(changed(before).as_deref(), Some(after), "{before:?}");
        }
    }

    #[test]
    fn a_file_that_would_change_its_meaning_is_refused() {
        for text in [
            // The line belongs to the value of another variable.
            "NOTE='one\nWAXJACK_KEY=old\n'\n",
            // Another variable uses this one.
            "WAXJACK_KEY=old\nCOPY=${WAXJACK_KEY}\n",
            "COPY=${WAXJACK_KEY}\nWAXJACK_KEY=old\nCOPY=${WAXJACK_KEY}\n",
            // The value goes on in the next line.
            "WAXJACK_KEY='old\n'\n",
        ] {
            assert_eq!(changed(text), None, "{text:?}");
        }
    }

    /// A directory that is deleted at the end of a test.
    struct Directory(PathBuf);

    impl Directory {
        fn new(test: &str) -> Self {
            let path = std::env::temp_dir().join(format!("laravel-waxjack-{}-{test}", std::process::id()));
            fs::create_dir_all(&path).unwrap();

            Self(path)
        }

        fn files(&self) -> Vec<std::ffi::OsString> {
            let mut files: Vec<_> = fs::read_dir(&self.0)
                .unwrap()
                .map(|file| file.unwrap().file_name())
                .collect();
            files.sort();

            files
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn set(file: &EnvFile) -> Result<(), EnvFileError> {
        file.set(&[(NAME, Zeroizing::new("new".to_owned()))])
    }

    #[test]
    fn a_failed_write_leaves_no_key_behind() {
        let directory = Directory::new("failed");
        // A file can't take the place of a directory.
        let file = EnvFile {
            path: directory.0.join(".env"),
            text: Zeroizing::default(),
            exists: true,
        };
        fs::create_dir(&file.path).unwrap();

        let error = set(&file).unwrap_err();
        assert!(matches!(error, EnvFileError::Write { .. }), "{error}");
        assert_eq!(directory.files(), [".env"]);
    }

    #[test]
    fn a_file_that_has_changed_since_it_was_read_stays() {
        let directory = Directory::new("changed");
        let path = directory.0.join(".env");
        let missing = EnvFile::read(&path).unwrap();
        fs::write(&path, "").unwrap();
        assert!(matches!(set(&missing), Err(EnvFileError::Changed)));
        fs::write(&path, "WAXJACK_KEY=another\n").unwrap();
        let old = EnvFile::read(&path).unwrap();

        assert!(matches!(set(&missing), Err(EnvFileError::Changed)));
        fs::write(&path, "WAXJACK_KEY=third\n").unwrap();
        assert!(matches!(set(&old), Err(EnvFileError::Changed)));
        assert_eq!(fs::read_to_string(&path).unwrap(), "WAXJACK_KEY=third\n");
        assert_eq!(directory.files(), [".env"]);

        fs::remove_file(&path).unwrap();
        assert!(matches!(set(&old), Err(EnvFileError::Changed)));
        set(&missing).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "WAXJACK_KEY=new\n");
    }

    #[cfg(unix)]
    #[test]
    fn nobody_else_can_read_the_new_file_before_it_is_done() {
        use std::os::unix::fs::PermissionsExt;

        let directory = Directory::new("mode");
        let path = directory.0.join(".env");
        fs::write(&path, "").unwrap();
        let file = EnvFile::read(&path).unwrap();

        let new = file.create(&directory.0.join("new")).unwrap();
        assert_eq!(new.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn an_error_shows_no_value() {
        let file = EnvFile {
            path: PathBuf::new(),
            text: Zeroizing::new("SECRET='hunter2\n".to_owned()),
            exists: true,
        };
        let error = file.variables([NAME]).unwrap_err();
        assert_eq!(error.to_string(), "`.env` has a line that can't be read");

        let error = with_variable(&file.text, NAME, "new").unwrap_err();
        assert!(!error.to_string().contains("hunter2"), "{error}");
    }
}
