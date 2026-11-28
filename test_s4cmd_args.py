import optparse
import unittest
from unittest import mock

import s4cmd


class SizeCommandArgsTest(unittest.TestCase):
  def run_cmd(self, args):
    handler = s4cmd.CommandHandler(optparse.Values())
    with mock.patch.object(s4cmd.CommandHandler, 's3handler') as s3handler:
      s3handler.return_value.size.return_value = []
      handler.run(args)
    return s3handler

  def test_du_without_path_is_invalid(self):
    for cmd in ('du', '_totalsize'):
      with self.assertRaises(s4cmd.InvalidArgument):
        self.run_cmd([cmd])

  def test_du_with_local_path_is_invalid(self):
    with self.assertRaises(s4cmd.InvalidArgument):
      self.run_cmd(['du', '/tmp/foo'])

  def test_du_with_s3_path(self):
    self.run_cmd(['du', 's3://bucket/key']).return_value.size.assert_called_once_with(['s3://bucket/key'])


if __name__ == '__main__':
  unittest.main()
