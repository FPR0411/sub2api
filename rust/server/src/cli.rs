use std::path::PathBuf;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub config: Option<PathBuf>,
    pub check_config: bool,
    pub version: bool,
    pub help: bool,
}

impl Args {
    pub fn parse(values: impl IntoIterator<Item = String>) -> Result<Self, &'static str> {
        let mut result = Self::default();
        let mut values = values.into_iter();
        while let Some(value) = values.next() {
            match value.as_str() {
                "--version" | "-V" => result.version = true,
                "--help" | "-h" => result.help = true,
                "--check-config" => result.check_config = true,
                "--config" => {
                    if result.config.is_some() {
                        return Err("--config may only be given once");
                    }
                    let path = values.next().ok_or("--config requires a file path")?;
                    if path.is_empty() || path.starts_with('-') {
                        return Err("--config requires a file path");
                    }
                    result.config = Some(path.into());
                }
                _ => return Err("unknown argument; use --help"),
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(values: &[&str]) -> Result<Args, &'static str> {
        Args::parse(values.iter().map(|s| s.to_string()))
    }

    #[test]
    fn no_arguments_selects_safe_health_only_defaults() {
        assert_eq!(parse(&[]).unwrap(), Args::default());
    }

    #[test]
    fn version_is_a_non_server_command() {
        assert!(parse(&["--version"]).unwrap().version);
    }

    #[test]
    fn validate_explicit_file_without_starting_listener() {
        let args = parse(&["--config", "test.json", "--check-config"]).unwrap();
        assert_eq!(args.config, Some(PathBuf::from("test.json")));
        assert!(args.check_config);
    }

    #[test]
    fn typo_and_missing_file_path_fail_instead_of_starting_service() {
        assert!(parse(&["--confg", "test.json"]).is_err());
        assert!(parse(&["--config"]).is_err());
        assert!(parse(&["--config", "--check-config"]).is_err());
    }
}
