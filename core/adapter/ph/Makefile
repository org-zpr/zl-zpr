.PHONY: all
all: build


.PHONY: build
build:
	cargo build --verbose

.PHONY: release
# Release build with the release-ph profile (panic=abort), as ph ships;
# the binary lands in target/release-ph/ at the repository root.
release:
	cargo build --profile release-ph

.PHONY: test
test:
	cargo test --verbose

.PHONY: clean
# Only this crate's artifacts: the target/ directory is the whole workspace's.
clean:
	cargo clean -p ph

TARGET_DIR = completions

.PHONY: completions
completions:
	cargo run --features complete --bin generate_completions -- --generate $(TARGET_DIR)

	@echo "\nInstallation of the completion script depends on your shell"
	@echo "\nBash: Source the file in your .bashrc or .bash_profile, or copy the file into one of the bash completions folders. Ensure you only have the completion in one completion folder"
	@echo "\nZsh: There are several ways, including using oh-my-zsh, the zsh_completions package, or creating a symlink to your completions file in the ~/.local/share/zsh/site-functions/ then adding that to your fpath"
	@echo "\nElvish: 'Use' the file in ~/.config/elvish/rc.elv"
	@echo "\nFish: Copy the file into ~/.config/fish/completions/"
	@echo "\nPowerShell: Use 'Import-Module' to add the script to your user profile\n"

.PHONY: clean-completions
clean-completions:
	rm -r $(TARGET_DIR)

