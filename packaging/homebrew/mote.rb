class Mote < Formula
  desc "Roaming remote shell with terminal state sync and hybrid key exchange"
  homepage "https://github.com/conreo/mote"
  version "0.6.3-beta.1"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-macos-arm64", using: :nounzip
      sha256 "1e2d177e9f2e3ad246e8fd9b232d3b06675b957906eb4b6c151128c1083c3fb7"
    end
    on_intel do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-macos-x86_64", using: :nounzip
      sha256 "e3cf362c373cc5010c5c57e3478f379ef5e3225888a4f38f7b0616aec3136a8d"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-linux-aarch64-static", using: :nounzip
      sha256 "83d097b0f77c735b05106270e970a29df55289c944bf6649757fd00bc93a5e23"
    end
    on_intel do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-linux-x86_64-static", using: :nounzip
      sha256 "442871b09d65f1138e0b62b000a8384e9823cf8e535fcb711bcfa5c79da76329"
    end
  end

  release_tag = "v#{version}"
  resource "manpage" do
    url "https://raw.githubusercontent.com/conreo/mote/#{release_tag}/packaging/mote.1", using: :nounzip
    sha256 "4c91de4f629babadf5efaac5e94bbaf84849672c6c54bf2ec8b4ce49432cec0b"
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
