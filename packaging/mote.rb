class Mote < Formula
  desc "Post-quantum, ultra-low-bandwidth roaming remote shell (pure Rust, zero C deps)"
  homepage "https://github.com/conreo/mote"
  version "0.6.2-beta.1"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-macos-arm64"
    end
    on_intel do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-macos-x86_64"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-linux-aarch64-static"
    end
    on_intel do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-linux-x86_64-static"
    end
  end

  def install
    bin.install Dir["mote-*"].first => "mote"
  end

  test do
    assert_match "Mote Unified Post-Quantum Benchmark", shell_output("#{bin}/mote bench")
  end
end
