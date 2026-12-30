class Torwaechter < Formula
  desc "Local macOS HTTP privacy recorder"
  homepage "https://github.com/HendrikReh/torwaechter"
  license "Apache-2.0"
  head "https://github.com/HendrikReh/torwaechter.git", branch: "master"

  depends_on "cmake" => :build
  depends_on "rust" => :build
  depends_on macos: :sequoia

  def install
    system "cargo", "install", *std_cargo_args
  end

  test do
    assert_match "record", shell_output("#{bin}/torwaechter --help")
  end
end
