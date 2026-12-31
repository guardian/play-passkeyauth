import ReleaseTransformations.*
import sbtversionpolicy.withsbtrelease.ReleaseVersion

ThisBuild / scalaVersion := "3.9.0"
ThisBuild / scalacOptions ++= Seq(
  "-explain",
  "-no-indent",
  "-release:17",
  "-Werror"
)
ThisBuild / scalafmtOnCompile := true

val playVersion = "3.0.12"

/*
 * To test whether any of these entries are redundant:
 * 1. Comment it out
 * 2. Run `sbt dependencyList`
 * 3. If no earlier version appears in the dependency list, the entry can be removed.
 */
val safeTransitiveDependencies = {
  val jacksonVersion = "2.23.1"
  Seq(
    "com.fasterxml.jackson.core" % "jackson-core" % jacksonVersion,
    "com.fasterxml.jackson.dataformat" % "jackson-dataformat-cbor" % jacksonVersion,
    "com.fasterxml.jackson.datatype" % "jackson-datatype-jdk8" % jacksonVersion,
    "com.fasterxml.jackson.datatype" % "jackson-datatype-jsr310" % jacksonVersion,
    "com.fasterxml.jackson.module" % "jackson-module-parameter-names" % jacksonVersion,
    "com.fasterxml.jackson.module" %% "jackson-module-scala" % jacksonVersion,
    "com.google.guava" % "guava" % "33.4.8-jre"
  )
}

lazy val root = project
  .in(file("."))
  .settings(
    licenses := Seq(License.Apache2),
    organization := "com.gu",
    name := "play-passkeyauth",
    libraryDependencies ++= Seq(
      "org.playframework" %% "play" % playVersion,
      "com.webauthn4j" % "webauthn4j-core" % "0.31.11.RELEASE",
      "org.playframework" %% "play-test" % playVersion % Test,
      "org.scalatestplus.play" %% "scalatestplus-play" % "7.0.2" % Test,
      "org.scalatestplus" %% "scalacheck-1-19" % "3.2.20.0" % Test
    ) ++ safeTransitiveDependencies,
    releaseVersion := ReleaseVersion.fromAggregatedAssessedCompatibilityWithLatestRelease().value,
    releaseProcess := Seq[ReleaseStep](
      checkSnapshotDependencies,
      inquireVersions,
      runClean,
      runTest,
      setReleaseVersion,
      commitReleaseVersion,
      tagRelease,
      setNextVersion,
      commitNextVersion
    )
  )

lazy val example = project
  .in(file("example"))
  .enablePlugins(PlayScala)
  .dependsOn(root)
  .settings(
    name := "play-passkeyauth-example",
    libraryDependencies += guice,
    publish / skip := true
  )
