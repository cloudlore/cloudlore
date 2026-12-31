#!/usr/bin/env bash
# Prints the Homebrew formula of a release.
# Usage: ./scripts/brew-formula.sh 0.1.0 owner/cloudlore SHA256SUMS
set -euo pipefail
version=$1 repo=$2 sums=$3
part() {
  local file="cloudlore-$version-$1.tar.gz" sum
  sum=$(awk -v f="$file" '$2 == f {print $1}' "$sums")
  [ -n "$sum" ] || { echo "$sums has no $file" >&2; exit 1; }
  printf '      url "https://github.com/%s/releases/download/v%s/%s"\n      sha256 "%s"\n' "$repo" "$version" "$file" "$sum"
}
mac_arm=$(part aarch64-apple-darwin)
mac_intel=$(part x86_64-apple-darwin)
linux_arm=$(part aarch64-unknown-linux-musl)
linux_intel=$(part x86_64-unknown-linux-musl)
cat <<RUBY
class Cloudlore < Formula
  desc "Local, read-only copy of an AWS account for AI agents"
  homepage "https://github.com/$repo"
  version "$version"
  license "Apache-2.0"

  on_macos do
    on_arm do
$mac_arm
    end
    on_intel do
$mac_intel
    end
  end

  on_linux do
    on_arm do
$linux_arm
    end
    on_intel do
$linux_intel
    end
  end

  def install
    bin.install "cloudlore"
    prefix.install "THIRD-PARTY.txt", "NOTICE"
    bash_completion.install "completions/cloudlore.bash" => "cloudlore"
    zsh_completion.install "completions/cloudlore.zsh" => "_cloudlore"
    fish_completion.install "completions/cloudlore.fish"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/cloudlore --version")
  end
end
RUBY
