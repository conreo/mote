class Mote < Formula
  desc "Roaming remote shell with terminal state sync and hybrid key exchange"
  homepage "https://github.com/conreo/mote"
  version "0.6.2-beta.1"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-macos-arm64", using: :nounzip
      sha256 "b1bc467868e7e9c5ece9b5df2fc64d632f610f2ed127049fa48ca6dd634ff26e"
    end
    on_intel do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-macos-x86_64", using: :nounzip
      sha256 "0a19fde6d6f190c06a093cfdd5b1d9e778f950ffc06ae886b79a4197505aa6a8"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-linux-aarch64-static", using: :nounzip
      sha256 "caad30cbf7e37a654160701a109b07e362785a0b6a4999746a50d0337bfcbb8f"
    end
    on_intel do
      url "https://github.com/conreo/mote/releases/download/v#{version}/mote-linux-x86_64-static", using: :nounzip
      sha256 "6f75003fb661d0030bde594203e05329fc658147d14ff7ce4808e4a90b17ef99"
    end
  end

  release_tag = "v#{version}"
  resource "manpage" do
    url "https://raw.githubusercontent.com/conreo/mote/#{release_tag}/packaging/mote.1", using: :nounzip
    sha256 "6e263b65030ae384b0ef7f739ffccfe0120dc4276726f9d98862d67324321324"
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
