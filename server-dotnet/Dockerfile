# The standalone website. Build from the repository root:
#   docker build -f server-dotnet/Dockerfile -t trafficmonitor-web .
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY app/static app/static
COPY server-dotnet/Directory.Build.props server-dotnet/nuget.config server-dotnet/
COPY server-dotnet/src server-dotnet/src
RUN dotnet publish server-dotnet/src/TrafficMonitor.Web -c Release -o /out

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /out .
# Sign-in cookies stay valid across restarts when the keys live on a volume.
RUN mkdir /keys && chown app /keys
ENV ASPNETCORE_HTTP_PORTS=8080 \
    TrafficMonitor__DataProtectionPath=/keys
USER app
VOLUME /keys
EXPOSE 8080
ENTRYPOINT ["dotnet", "TrafficMonitor.Web.dll"]
