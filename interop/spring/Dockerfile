FROM maven:3.9.11-eclipse-temurin-21
WORKDIR /peer
COPY pom.xml .
RUN mvn -B org.apache.maven.plugins:maven-dependency-plugin:3.9.0:copy-dependencies
COPY Authenticate.java Capture.java .
RUN javac -Xlint:deprecation -cp 'target/dependency/*' Authenticate.java Capture.java
ENTRYPOINT ["java", "-cp", ".:target/dependency/*", "Authenticate"]
