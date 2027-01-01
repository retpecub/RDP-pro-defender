# Third-party dependencies and build tools

The MIT license in this repository is for the original RDP Pro Defend source, documentation and artwork. It does not change the license of third-party tools or platform components.

- Windows and .NET Framework 4.7.2: Microsoft platform components, governed by their respective Microsoft license terms. The application references the installed framework; it does not redistribute the framework here.
- WiX Toolset SDK 5.0.2 and WixToolset.Util.wixext 5.0.2: listed as Microsoft Reciprocal License (MS-RL) on NuGet; used to build the MSI. See https://www.nuget.org/packages/WixToolset.Sdk/5.0.2 and https://www.nuget.org/packages/WixToolset.Util.wixext/5.0.2. The source archive does not bundle these packages.
- GitHub Actions build tools: actions/checkout, actions/setup-dotnet and actions/upload-artifact are referenced in the workflow, not bundled.
- The validation environment used Microsoft .NET SDK 8 (Roslyn) and Mono. These tools are not bundled in the source archive.
