"""The auth plugin's commands:

  python -m voyager.analyzers.auth.cli report  <case> [-o OUT] [--title T]   the report (Release 4: voyager.auth_analysis)
  python -m voyager.analyzers.auth.cli bf      <case> [system ...]          who sent failed logons to whom (voyager.bf_check)
  python -m voyager.analyzers.auth.cli samples <case> [-n N] [--all]        sample events per kind (voyager.auth_samples)
"""
import sys


def main(argv=None):
    from voyager.analyzers.auth import bf, report, samples
    argv = list(sys.argv[1:] if argv is None else argv)
    cmds = {"report": report.main, "bf": bf.main, "samples": samples.main}
    if not argv or argv[0] not in cmds:
        print(__doc__, file=sys.stderr)
        return 2
    return cmds[argv[0]](argv[1:])


if __name__ == "__main__":
    sys.exit(main())
