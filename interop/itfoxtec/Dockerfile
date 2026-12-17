FROM mcr.microsoft.com/dotnet/sdk:8.0
WORKDIR /peer
RUN dotnet new console --no-restore && dotnet add package ITfoxtec.Identity.Saml2 --version 4.23.1
COPY Program.cs .
RUN dotnet build --no-restore
ENTRYPOINT ["dotnet", "bin/Debug/net8.0/peer.dll"]
