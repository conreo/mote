class Mote < Formula
  desc "Roaming remote shell with terminal state sync and hybrid key exchange"
  homepage "https://github.com/conreo/mote"
  version "0.7.0-beta.1"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-macos-arm64", using: :nounzip
      sha256 "7e2e5ad9cf7566b770a2b6b5a8886cb2ef7509754f71c036b6160cff01c2fc4f"
    end
    on_intel do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-macos-x86_64", using: :nounzip
      sha256 "4234f053bf5c0e52e52edec41db0148e93c3859d47f1fc40f6842b08748b4922"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-linux-aarch64-static", using: :nounzip
      sha256 "89cefd3a0ed99bded6d91924d16a7a6a6921ba2ef15b9c2717f630acce61c9dc"
    end
    on_intel do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-linux-x86_64-static", using: :nounzip
      sha256 "af3b79e60f1bf79cff6ddc0202bccc4b582e86cde0c55d8a00190877e02a98fe"
    end
  end

  release_tag = "v#{version}"
  resource "manpage" do
    url "https://raw.githubusercontent.com/conreo/mote/#{release_tag}/packaging/mote.1", using: :nounzip
    sha256 "3924935183faf212fcd8b8356edbe1853c420cd699d16b0b450c778ed3f53550"
  end

  def install
    bin.install Dir["mote-*"].fetch(0) => "mote"
    man1.install resource("manpage")
  end

  test do
    assert_match "mote #{version}", shell_output("#{bin}/mote --version")
    assert_match "Mote Unified Post-Quantum Benchmark", shell_output("#{bin}/mote bench")
  end
end
