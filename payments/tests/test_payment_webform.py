# Copyright (c) 2026, Frappe Technologies and Contributors
# See license.txt

import inspect
import json
from unittest import TestCase
from unittest.mock import MagicMock, patch

import frappe

from payments.overrides import payment_webform

# the endpoint without its whitelist and rate limit wrappers, which need a request
accept = inspect.unwrap(payment_webform.accept)


class TestPaymentWebFormAccept(TestCase):
	"""Runs without a site: the documents and the database are stand-ins."""

	def submit(self, data, published=1, **kwargs):
		web_form = MagicMock(
			doc_type="Donation",
			published=published,
			allow_edit=1,
			login_required=0,
			web_form_fields=[frappe._dict(fieldname="email")],
		)
		if not published:
			web_form.raise_if_unpublished.side_effect = frappe.PermissionError
		meta = MagicMock()
		meta.get_field.return_value = frappe._dict(fieldtype="Data")

		with (
			patch.object(frappe, "get_lazy_doc", return_value=web_form),
			patch.object(frappe, "get_meta", return_value=meta) as self.get_meta,
			patch.object(frappe, "new_doc", return_value=MagicMock()) as self.new_doc,
			patch.object(frappe, "get_doc", return_value=MagicMock()) as self.get_doc,
			patch.object(frappe.local, "flags", frappe._dict(), create=True),
		):
			self.new_doc.return_value.name = None
			return accept(web_form="donation", data=json.dumps(data), **kwargs)

	def test_insert_uses_the_web_forms_doctype(self):
		self.submit({"doctype": "User", "email": "guest@example.com"})
		self.get_meta.assert_called_once_with("Donation")
		self.new_doc.assert_called_once_with("Donation")

	def test_insert_needs_no_doctype_in_the_data(self):
		self.submit({"email": "guest@example.com"})
		self.new_doc.assert_called_once_with("Donation")

	def test_update_uses_the_web_forms_doctype(self):
		self.submit({"doctype": "User", "name": "Administrator", "email": "guest@example.com"})
		self.get_doc.assert_called_once_with("Donation", "Administrator")

	def test_unpublished_web_form_is_refused(self):
		with self.assertRaises(frappe.PermissionError):
			self.submit({"email": "guest@example.com"}, published=0)
		self.new_doc.assert_not_called()
