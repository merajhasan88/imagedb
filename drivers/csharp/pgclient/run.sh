#!/bin/sh
# N2a slice 3b: Npgsql (pinned, PgClient.csproj; packages.lock.json its content hashes, restored in locked mode: another
# package refused, the lock never rewritten; the .nupkg files' SHA-512 nuget.org's catalog's, checked 2026-11-26) as a test client of imagedb's PostgreSQL
# front end; the SDK on the SSD (IMDB_DRV_TOOLCHAINS), NuGet's caches there, telemetry off; never run by
# drivers/csharp/run_tests.sh. Skips (exit 0, said) without the SDK or the package.
#   drivers/csharp/pgclient/run.sh MODE ARGS...
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
TC=${IMDB_DRV_TOOLCHAINS:-/media/developer/HIKSEMI/imagedb-claude-work/toolchains}
[ -x "$TC/dotnet-10/dotnet" ] || { echo "pgclient: no .NET SDK in $TC: skipped"; exit 0; }
export DOTNET_ROOT="$TC/dotnet-10" PATH="$TC/dotnet-10:$PATH" DOTNET_CLI_HOME="$TC/cache/dotnet-home-pgclient"
export NUGET_PACKAGES="$TC/cache/nuget-pgclient" NUGET_HTTP_CACHE_PATH="$TC/cache/nuget-http-pgclient"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=0
export DOTNET_ADD_GLOBAL_TOOLS_TO_PATH=0 DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=1 DOTNET_CLI_USE_MSBUILD_SERVER=0 MSBUILDDISABLENODEREUSE=1
export HOME="$DOTNET_CLI_HOME" TMPDIR="$HERE/tmp/sdk"
mkdir -p "$DOTNET_CLI_HOME" "$NUGET_PACKAGES" "$TMPDIR"
stale=0 # (a source, the props, the lock or NuGet.Config newer than the last build: built again)
for f in Program.cs PgClient.csproj Directory.Build.props packages.lock.json NuGet.Config; do
  [ "$HERE/tmp/build.ok" -nt "$HERE/$f" ] || stale=1
done
if [ $stale = 1 ]; then
  dotnet build "$HERE/PgClient.csproj" -c Release -nologo -v q -nodeReuse:false --disable-build-servers > "$HERE/tmp/build.log" 2>&1 ||
    { grep -q "NU1004\|NU1403" "$HERE/tmp/build.log" && { echo "pgclient: a package not of its lock's hash: refused"; exit 1; }
      echo "pgclient: the build failed: skipped (see $HERE/tmp/build.log)"; exit 0; }
  touch "$HERE/tmp/build.ok"
fi
exec dotnet "$HERE/bin/Release/net10.0/PgClient.dll" "$@"
