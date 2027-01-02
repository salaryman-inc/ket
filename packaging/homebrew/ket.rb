# Homebrew formula template for ket (https://github.com/salaryman-inc/ket)
# When cutting a release, update `version` and replace each `REPLACE_WITH_SHA256_*`
# placeholder with the SHA-256 digest of the corresponding archive from the release bundle.
class Ket < Formula
  desc "Semantic Version Control & Agentic Frontier Engine"
  homepage "https://github.com/salaryman-inc/ket"
  version "0.2.0"

  on_macos do
    on_arm do
      url "https://github.com/salaryman-inc/ket/releases/download/v#{version}/ket-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_AARCH64_APPLE_DARWIN"
    end

    on_intel do
      url "https://github.com/salaryman-inc/ket/releases/download/v#{version}/ket-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_X86_64_APPLE_DARWIN"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/salaryman-inc/ket/releases/download/v#{version}/ket-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_AARCH64_UNKNOWN_LINUX_GNU"
    end

    on_intel do
      url "https://github.com/salaryman-inc/ket/releases/download/v#{version}/ket-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_X86_64_UNKNOWN_LINUX_GNU"
    end
  end

  def install
    bin.install "ket"
    bin.install "ket-daemon"
    bin.install "ket-lang-hcl"
    bin.install "ket-lang-container"
    bin.install "ket-lang-kubernetes"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ket --version")
    assert_match version.to_s, shell_output("#{bin}/ket-daemon --version")
    assert_path_exists bin/"ket-lang-hcl"
    assert_path_exists bin/"ket-lang-container"
    assert_path_exists bin/"ket-lang-kubernetes"
    system bin/"ket", "init", testpath, "--actor", "brew-test"
    assert_path_exists testpath/".ket/config.json"
  end
end
