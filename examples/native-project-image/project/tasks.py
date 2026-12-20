"""Tasks for the runner that the project image installs. Run: invoke test --preset gcc8"""

from invoke import task


@task
def test(context, preset="gcc16"):
    context.run(f"bash build.sh {preset}")
